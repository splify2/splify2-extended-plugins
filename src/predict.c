#include "predict.h"
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
struct dpi_predictor {
    struct dpi_predict_row **table;
    uint32_t buckets, count, sweep;
    struct dpi_lru lru;
    uint64_t limit,evicted;
};
#define FNV_PRIME UINT64_C(1099511628211)
uint64_t dpi_predict_group_signature(unsigned group) {return UINT64_C(0x8000000000000000)|group;}
/* Корзина по признаку без подписи: все рецепты одного признака в одной цепочке,
 * поэтому их можно перечислить, не просматривая таблицу целиком. */
static uint32_t slot(uint32_t buckets,uint8_t feature,uint32_t epoch,uint64_t key) {
    uint64_t h=UINT64_C(14695981039346656037)^feature;
    h=(h^epoch)*FNV_PRIME;h=(h^key)*FNV_PRIME;
    h^=h>>33;h*=UINT64_C(0xff51afd7ed558ccd);h^=h>>33;
    return (uint32_t)h&(buckets-1);
}
struct dpi_predictor *dpi_predict_new(void) {
    struct dpi_predictor *p=calloc(1,sizeof(*p));if(!p)return NULL;
    p->buckets=256;p->table=calloc(p->buckets,sizeof(*p->table));
    if(!p->table){free(p);return NULL;}
    return p;
}
void dpi_predict_free(struct dpi_predictor *p) {
    if(!p)return;
    for(uint32_t i=0;i<p->buckets;++i)for(struct dpi_predict_row *r=p->table[i],*next;r;r=next){next=r->next;free(r);}
    free(p->table);free(p);
}
unsigned dpi_predict_count(const struct dpi_predictor *p) {return p?p->count:0;}
uint64_t dpi_predict_evicted(const struct dpi_predictor *p) {return p?p->evicted:0;}
static struct dpi_predict_row *find(const struct dpi_predictor *p,uint8_t feature,uint32_t epoch,uint64_t key,uint64_t signature) {
    for(struct dpi_predict_row *r=p->table[slot(p->buckets,feature,epoch,key)];r;r=r->next)
        if(r->feature==feature&&r->epoch==epoch&&r->key==key&&r->signature==signature)return r;
    return NULL;
}
static void row_remove(struct dpi_predictor *p,struct dpi_predict_row *r) {
    for(struct dpi_predict_row **x=&p->table[slot(p->buckets,r->feature,r->epoch,r->key)];*x;x=&(*x)->next)
        if(*x==r){*x=r->next;break;}
    dpi_lru_unlink(&p->lru,&r->lru);--p->count;free(r);
}
uint64_t dpi_predict_limit(const struct dpi_predictor *p) {return p?p->limit:0;}
void dpi_predict_set_limit(struct dpi_predictor *p,uint64_t rows) {
    if(!p)return;
    p->limit=rows;
    while(rows&&p->count>rows&&p->lru.tail){row_remove(p,(struct dpi_predict_row *)((char *)p->lru.tail-offsetof(struct dpi_predict_row,lru)));++p->evicted;}
}
static bool grow(struct dpi_predictor *p) {
    uint32_t buckets=p->buckets*2;struct dpi_predict_row **table=calloc(buckets,sizeof(*table));
    if(!table)return false;
    for(uint32_t i=0;i<p->buckets;++i)for(struct dpi_predict_row *r=p->table[i],*next;r;r=next){
        next=r->next;uint32_t b=slot(buckets,r->feature,r->epoch,r->key);r->next=table[b];table[b]=r;}
    free(p->table);p->table=table;p->buckets=buckets;return true;
}
static struct dpi_predict_row *open_row(struct dpi_predictor *p,uint8_t feature,uint32_t epoch,uint64_t key,uint64_t signature,const struct dpi_recipe *recipe) {
    struct dpi_predict_row *r=find(p,feature,epoch,key,signature);if(r){dpi_lru_front(&p->lru,&r->lru);return r;}
    if(p->limit&&p->count>=p->limit&&p->lru.tail){row_remove(p,(struct dpi_predict_row *)((char *)p->lru.tail-offsetof(struct dpi_predict_row,lru)));++p->evicted;}
    if(p->count>=p->buckets*2&&p->buckets<(UINT32_C(1)<<30))(void)grow(p);
    r=calloc(1,sizeof(*r));if(!r)return NULL;
    r->feature=feature;r->epoch=epoch;r->key=key;r->signature=signature;if(recipe)r->recipe=*recipe;
    uint32_t b=slot(p->buckets,feature,epoch,key);r->next=p->table[b];p->table[b]=r;++p->count;
    dpi_lru_front(&p->lru,&r->lru);
    return r;
}
static void bump(struct dpi_predict_row *r,bool success,uint64_t now) {
    if(r->tries==UINT16_MAX){r->tries/=2;r->ok/=2;}
    ++r->tries;if(success)++r->ok;
    r->expires_ms=now>UINT64_MAX-DPI_PREDICT_ROW_MS?UINT64_MAX:now+DPI_PREDICT_ROW_MS;
}
void dpi_predict_record(struct dpi_predictor *p,const struct dpi_predict_key *k,const struct dpi_recipe *r,bool success,uint64_t now) {
    if(!p||!r->count)return;
    uint64_t signature=dpi_recipe_signature(r),group=dpi_predict_group_signature(dpi_recipe_group(r));
    for(unsigned f=0;f<DPI_FEATURES;++f){
        struct dpi_predict_row *row=open_row(p,(uint8_t)f,k->epoch,k->key[f],signature,r);if(row)bump(row,success,now);
        row=open_row(p,(uint8_t)f,k->epoch,k->key[f],group,NULL);if(row)bump(row,success,now);
    }
}
/* Вес признака: имя говорит о цели больше всего, подсеть — о маршруте, класс
 * отказа — о том, что вообще помогает от такого симптома. Строка семейства
 * заменяет строку рецепта вдвое слабее, если у рецепта под признаком опыта нет. */
static const unsigned weight[DPI_FEATURES]={6,4,2}; /* в половинках, чтобы вес семейства был целым */
static unsigned estimate(const struct dpi_predictor *p,const struct dpi_predict_key *k,const struct dpi_recipe *r,uint64_t now,unsigned *evidence) {
    uint64_t signature=dpi_recipe_signature(r),group=dpi_predict_group_signature(dpi_recipe_group(r));
    uint64_t num=0,den=0;*evidence=0;
    for(unsigned f=0;f<DPI_FEATURES;++f){
        const struct dpi_predict_row *row=find(p,(uint8_t)f,k->epoch,k->key[f],signature);
        unsigned w=weight[f];
        if(!row||row->expires_ms<=now){row=find(p,(uint8_t)f,k->epoch,k->key[f],group);w/=2;}
        if(!row||row->expires_ms<=now||row->ok>row->tries)continue;
        num+=(uint64_t)w*row->ok;den+=(uint64_t)w*row->tries;
        if(row->tries>*evidence)*evidence=row->tries; /* один итог питает все признаки: считаем наибольшее, не сумму */
    }
    return (unsigned)(((num+2)*1000)/(den+4)); /* сглаживание Лапласа (в половинках): без опыта 500 */
}
int dpi_predict_best(const struct dpi_predictor *p,const struct dpi_predict_key *k,const struct dpi_recipe *c,unsigned count,uint64_t now) {
    if(!p||!count)return -1;
    int best=-1;unsigned top=0,second=0,evidence_best=0;
    for(unsigned i=0;i<count;++i){
        unsigned evidence,score=estimate(p,k,&c[i],now,&evidence);
        if(score>top||best<0){if(best>=0)second=top;top=score;best=(int)i;evidence_best=evidence;}
        else if(score>second)second=score;
    }
    if(best<0||evidence_best<DPI_PREDICT_MIN_EVIDENCE||top<DPI_PREDICT_MIN_SCORE||top-second<DPI_PREDICT_MARGIN)return -1;
    return best;
}
unsigned dpi_predict_collect(const struct dpi_predictor *p,const struct dpi_predict_key *k,uint64_t now,struct dpi_recipe *out,unsigned max) {
    if(!p||!max)return 0;
    if(max>DPI_PREDICT_COLLECT_MAX)max=DPI_PREDICT_COLLECT_MAX;
    unsigned n=0,scores[DPI_PREDICT_COLLECT_MAX];
    for(unsigned f=0;f<DPI_FEATURES;++f)
        for(const struct dpi_predict_row *r=p->table[slot(p->buckets,(uint8_t)f,k->epoch,k->key[f])];r;r=r->next){
            if(r->feature!=f||r->epoch!=k->epoch||r->key!=k->key[f]||!r->recipe.count||r->expires_ms<=now)continue;
            bool seen=false;for(unsigned i=0;i<n;++i)if(dpi_recipe_signature(&out[i])==r->signature)seen=true;
            if(seen)continue;
            unsigned evidence,score=estimate(p,k,&r->recipe,now,&evidence);
            if(evidence<DPI_PREDICT_MIN_EVIDENCE||score<DPI_PREDICT_MIN_SCORE)continue;
            unsigned at=n<max&&n<DPI_PREDICT_COLLECT_MAX?n:max;
            if(at==max){ /* полно: заменить худшего, если новый лучше */
                unsigned worst=0;for(unsigned i=1;i<n;++i)if(scores[i]<scores[worst])worst=i;
                if(scores[worst]>=score)continue;
                at=worst;
            }else ++n;
            out[at]=r->recipe;scores[at]=score;
        }
    for(unsigned i=1;i<n;++i){struct dpi_recipe x=out[i];unsigned sc=scores[i],j=i; /* лучшие первыми */
        while(j&&scores[j-1]<sc){out[j]=out[j-1];scores[j]=scores[j-1];--j;}
        out[j]=x;scores[j]=sc;}
    return n;
}
void dpi_predict_expire(struct dpi_predictor *p,uint64_t now) {
    if(!p)return;
    for(unsigned n=0;n<8;++n){
        uint32_t b=p->sweep++&(p->buckets-1);
        for(struct dpi_predict_row **x=&p->table[b];*x;){
            struct dpi_predict_row *r=*x;
            if(r->expires_ms<=now){*x=r->next;dpi_lru_unlink(&p->lru,&r->lru);free(r);--p->count;}else x=&r->next;
        }
    }
}
void dpi_predict_each(const struct dpi_predictor *p,dpi_predict_each_fn fn,void *ctx) {
    if(!p)return;
    for(uint32_t i=0;i<p->buckets;++i)for(const struct dpi_predict_row *r=p->table[i];r;r=r->next)fn(ctx,r);
}
bool dpi_predict_restore(struct dpi_predictor *p,const struct dpi_predict_row *row) {
    if(!p||row->feature>=DPI_FEATURES||!row->tries||row->ok>row->tries)return false;
    struct dpi_predict_row *r=open_row(p,row->feature,row->epoch,row->key,row->signature,&row->recipe);if(!r)return false;
    r->ok=row->ok;r->tries=row->tries;r->expires_ms=row->expires_ms;return true;
}
