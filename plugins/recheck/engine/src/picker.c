#include "picker.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <sys/random.h>
static const char *suffix(const char *);
static struct dpi_family_prior *family_for(const struct dpi_picker *,const struct dpi_target *);
static bool denied(const struct dpi_picker *,const struct dpi_target *);
static bool family_ready(const struct dpi_family_prior *f);
static void predict_key(const struct dpi_target *,unsigned klass,struct dpi_predict_key *);
struct family_keys { unsigned count;char key[3][254]; };
static void keys_of(const struct dpi_target *,struct family_keys *);
static struct dpi_family_prior *family_at(const struct dpi_picker *,const struct dpi_target *,const char *key);
bool dpi_target_equal(const struct dpi_target *a, const struct dpi_target *b) {
    return a->family == b->family && a->proto == b->proto && a->variant==b->variant && a->port == b->port &&
           a->path_epoch == b->path_epoch && !memcmp(a->address, b->address, 16) &&
           !strncmp(a->host, b->host, sizeof(a->host));
}
static bool recipe_equal(const struct dpi_recipe *a,const struct dpi_recipe *b) {
    if(a->id!=b->id||a->count!=b->count)return false;
    for(unsigned i=0;i<a->count&&i<DPI_MAX_MODS;++i){const struct dpi_modification *x=&a->mods[i],*y=&b->mods[i];
        if(x->kind!=y->kind||x->repeats!=y->repeats||x->fooling!=y->fooling||x->position!=y->position||x->overlap!=y->overlap)return false;}
    return true;
}
static uint64_t after(uint64_t now, uint64_t delta) { return now > UINT64_MAX - delta ? UINT64_MAX : now + delta; }
#define FNV_PRIME UINT64_C(1099511628211)
static uint64_t hash_final(uint64_t h) {h^=h>>33;h*=UINT64_C(0xff51afd7ed558ccd);return h^(h>>33);}
static uint64_t hash_fixed(const struct dpi_picker *p,const struct dpi_target *t) {
    uint64_t h=p->hash_salt^UINT64_C(14695981039346656037);
    const uint8_t fixed[]={t->family,t->proto,t->variant,(uint8_t)(t->port>>8),(uint8_t)t->port,
        (uint8_t)(t->path_epoch>>24),(uint8_t)(t->path_epoch>>16),(uint8_t)(t->path_epoch>>8),(uint8_t)t->path_epoch};
    for(unsigned i=0;i<sizeof(fixed);++i)h=(h^fixed[i])*FNV_PRIME;
    return h;
}
/* Корзина по полному ключу. Раньше имена одного CDN делили одну четырёхместную
 * корзину, чтобы тысяча имён не вытеснила остальные; теперь таблица растёт, и
 * это ограничение больше не нужно. */
static uint64_t hash_target(const struct dpi_picker *p,const struct dpi_target *t) {
    uint64_t h=hash_fixed(p,t);
    for(unsigned i=0;i<sizeof(t->address);++i)h=(h^t->address[i])*FNV_PRIME;
    for(unsigned i=0;i<sizeof(t->host)&&t->host[i];++i)h=(h^(uint8_t)t->host[i])*FNV_PRIME;
    return hash_final(h);
}
/* Индекс по имени: тот же хозяин на другом адресе. Адрес в ключ не входит. */
static uint64_t hash_host(const struct dpi_picker *p,const struct dpi_target *t) {
    uint64_t h=hash_fixed(p,t);
    for(unsigned i=0;i<sizeof(t->host)&&t->host[i];++i)h=(h^(uint8_t)t->host[i])*FNV_PRIME;
    return hash_final(h);
}
static struct dpi_cache_entry *find(const struct dpi_picker *p,const struct dpi_target *t) {
    if(!p->cache_buckets)return NULL;
    for(struct dpi_cache_entry *c=p->cache[hash_target(p,t)&(p->cache_buckets-1)];c;c=c->next)
        if(c->used&&dpi_target_equal(&c->target,t))return c;
    return NULL;
}
static void host_link(struct dpi_picker *p,struct dpi_cache_entry *c) {
    struct dpi_cache_entry **head=&p->host_heads[hash_host(p,&c->target)&(p->host_buckets-1)];
    c->host_next=*head;*head=c;
}
static void host_unlink(struct dpi_picker *p,struct dpi_cache_entry *c) {
    for(struct dpi_cache_entry **x=&p->host_heads[hash_host(p,&c->target)&(p->host_buckets-1)];*x;x=&(*x)->host_next)
        if(*x==c){*x=c->host_next;return;}
}
/* Рост без выделения записей: перевешиваются только цепочки. */
static bool cache_grow(struct dpi_picker *p) {
    uint32_t buckets=p->cache_buckets*2;
    struct dpi_cache_entry **table=calloc(buckets,sizeof(*table)),**hosts=calloc(buckets,sizeof(*hosts));
    if(!table||!hosts){free(table);free(hosts);return false;}
    for(uint32_t i=0;i<p->cache_buckets;++i)for(struct dpi_cache_entry *c=p->cache[i],*next;c;c=next){
        next=c->next;uint32_t b=(uint32_t)hash_target(p,&c->target)&(buckets-1);c->next=table[b];table[b]=c;}
    free(p->cache);free(p->host_heads);p->cache=table;p->host_heads=hosts;p->cache_buckets=p->host_buckets=buckets;
    for(uint32_t i=0;i<buckets;++i)for(struct dpi_cache_entry *c=table[i];c;c=c->next)c->host_next=NULL;
    for(uint32_t i=0;i<buckets;++i)for(struct dpi_cache_entry *c=table[i];c;c=c->next)host_link(p,c);
    return true;
}
static void entry_free(struct dpi_picker *p,struct dpi_cache_entry *c) {
    struct dpi_cache_entry **x=&p->cache[hash_target(p,&c->target)&(p->cache_buckets-1)];
    while(*x&&*x!=c)x=&(*x)->next;
    if(*x){*x=c->next;host_unlink(p,c);dpi_lru_unlink(&p->cache_lru,&c->lru);--p->cache_count;}
    free(c);
}
/* Давность: запись, которой пользовались, уходит в голову списка. Часы picker
 * (clock_ms) идут от вызывающего; запись «сегодня» получает их отметку. */
static struct dpi_cache_entry scratch_entry; /* нет памяти совсем: решение не сохранится, вызов не падает */
static void touch(struct dpi_picker *p,struct dpi_cache_entry *c,uint64_t now) {
    if(now>p->clock_ms)p->clock_ms=now;
    if(c==&scratch_entry)return;
    c->last_used_ms=p->clock_ms;dpi_lru_front(&p->cache_lru,&c->lru);
}
static struct dpi_cache_entry *lru_cache_tail(const struct dpi_picker *p) {
    return p->cache_lru.tail?(struct dpi_cache_entry *)((char *)p->cache_lru.tail-offsetof(struct dpi_cache_entry,lru)):NULL;
}
static void cache_evict_one(struct dpi_picker *p) {
    struct dpi_cache_entry *v=lru_cache_tail(p);if(!v)return;
    entry_free(p,v);++p->evictions;
}
/* Новая запись. Таблица растёт без предела; заданный предел числа записей
 * вытесняет давно не использованное (в хвосте списка давности). */
static struct dpi_cache_entry *entry_make(struct dpi_picker *p,const struct dpi_target *t) {
    while(p->cache_limit&&p->cache_count>=p->cache_limit&&p->cache_lru.tail)cache_evict_one(p);
    if(p->cache_count>=p->cache_buckets*2&&p->cache_buckets<(UINT32_C(1)<<30))(void)cache_grow(p);
    struct dpi_cache_entry *c=calloc(1,sizeof(*c));
    if(!c&&p->cache_lru.tail){cache_evict_one(p);c=calloc(1,sizeof(*c));} /* нет памяти: освободить давнее, а не остановить обход */
    if(!c)return NULL;
    c->used=true;c->target=*t;
    uint32_t b=(uint32_t)hash_target(p,t)&(p->cache_buckets-1);c->next=p->cache[b];p->cache[b]=c;++p->cache_count;host_link(p,c);
    touch(p,c,0);
    return c;
}
static struct dpi_cache_entry *entry(struct dpi_picker *p,const struct dpi_target *t) {
    struct dpi_cache_entry *c=find(p,t);if(c){touch(p,c,0);return c;}
    c=entry_make(p,t);
    if(c)return c;
    memset(&scratch_entry,0,sizeof(scratch_entry));scratch_entry.used=true;scratch_entry.target=*t;return &scratch_entry;
}
struct dpi_cache_entry *dpi_pick_slot(struct dpi_picker *p,const struct dpi_target *t) {return entry(p,t);}
unsigned dpi_pick_count(const struct dpi_picker *p) {return p->cache_count;}
unsigned dpi_pick_family_count(const struct dpi_picker *p) {return p->family_count;}
void dpi_pick_each(const struct dpi_picker *p,dpi_pick_each_fn fn,void *ctx) {
    for(uint32_t i=0;i<p->cache_buckets;++i)for(const struct dpi_cache_entry *c=p->cache[i];c;c=c->next)if(c->used)fn(ctx,c);
}
void dpi_pick_family_each(const struct dpi_picker *p,dpi_pick_family_each_fn fn,void *ctx) {
    for(uint32_t i=0;i<p->family_buckets;++i)for(const struct dpi_family_prior *f=p->families[i];f;f=f->next)if(f->used)fn(ctx,f);
}
/* Семейства: та же цепочечная таблица, ключ — суффикс и контекст. */
static uint64_t hash_family_key(const struct dpi_picker *p,uint8_t family,uint8_t proto,uint8_t variant,uint16_t port,uint32_t epoch,const char *key) {
    struct dpi_target t={.family=family,.proto=proto,.variant=variant,.port=port,.path_epoch=epoch};
    uint64_t h=hash_fixed(p,&t);
    for(size_t i=0;key[i];++i)h=(h^(uint8_t)key[i])*FNV_PRIME;
    return hash_final(h);
}
static uint64_t hash_family(const struct dpi_picker *p,const struct dpi_family_prior *f) {
    return hash_family_key(p,f->family,f->proto,f->variant,f->port,f->epoch,f->suffix);
}
static bool family_grow(struct dpi_picker *p) {
    uint32_t buckets=p->family_buckets*2;
    struct dpi_family_prior **table=calloc(buckets,sizeof(*table));if(!table)return false;
    for(uint32_t i=0;i<p->family_buckets;++i)for(struct dpi_family_prior *f=p->families[i],*next;f;f=next){
        next=f->next;uint32_t b=(uint32_t)hash_family(p,f)&(buckets-1);f->next=table[b];table[b]=f;}
    free(p->families);p->families=table;p->family_buckets=buckets;return true;
}
static struct dpi_family_prior *family_find(const struct dpi_picker *p,uint8_t family,uint8_t proto,uint8_t variant,uint16_t port,uint32_t epoch,const char *key) {
    if(!p->family_buckets)return NULL;
    for(struct dpi_family_prior *f=p->families[hash_family_key(p,family,proto,variant,port,epoch,key)&(p->family_buckets-1)];f;f=f->next)
        if(f->used&&f->family==family&&f->proto==proto&&f->variant==variant&&f->port==port&&f->epoch==epoch&&!strcmp(f->suffix,key))return f;
    return NULL;
}
static void family_remove(struct dpi_picker *p,struct dpi_family_prior *f) {
    struct dpi_family_prior **x=&p->families[hash_family(p,f)&(p->family_buckets-1)];
    while(*x&&*x!=f)x=&(*x)->next;
    if(*x){*x=f->next;dpi_lru_unlink(&p->family_lru,&f->lru);--p->family_count;}
    free(f);
}
/* Новое место для семейства; таблица растёт без предела, заданный предел
 * вытесняет давно не использованную семью. Ключ вызывающий уже проверил на
 * отсутствие. */
static struct dpi_family_prior family_scratch; /* нет памяти: запись не сохранится, вызов не падает */
static struct dpi_family_prior *family_make(struct dpi_picker *p,const struct dpi_family_prior *seed) {
    while(p->family_limit&&p->family_count>=p->family_limit&&p->family_lru.tail){
        family_remove(p,(struct dpi_family_prior *)((char *)p->family_lru.tail-offsetof(struct dpi_family_prior,lru)));++p->evictions;}
    if(p->family_count>=p->family_buckets*2&&p->family_buckets<(UINT32_C(1)<<30))(void)family_grow(p);
    struct dpi_family_prior *f=malloc(sizeof(*f));if(!f)return NULL;
    *f=*seed;f->used=true;f->lru=(struct dpi_lru_node){0};
    uint32_t b=(uint32_t)hash_family(p,f)&(p->family_buckets-1);f->next=p->families[b];p->families[b]=f;++p->family_count;
    dpi_lru_front(&p->family_lru,&f->lru);
    return f;
}
static void family_touch(struct dpi_picker *p,struct dpi_family_prior *f) {if(f!=&family_scratch)dpi_lru_front(&p->family_lru,&f->lru);}
void dpi_picker_init(struct dpi_picker *p) {
    memset(p,0,sizeof(*p));
    if(getrandom(&p->hash_salt,sizeof(p->hash_salt),GRND_NONBLOCK)!=(ssize_t)sizeof(p->hash_salt))p->hash_salt=UINT64_C(0x7265636865636b31);
    p->cache_buckets=p->host_buckets=DPI_CACHE_INITIAL_BUCKETS;p->family_buckets=DPI_FAMILY_INITIAL_BUCKETS;
    p->cache=calloc(p->cache_buckets,sizeof(*p->cache));p->host_heads=calloc(p->host_buckets,sizeof(*p->host_heads));
    p->families=calloc(p->family_buckets,sizeof(*p->families));
    p->predict=dpi_predict_new();
    if(!p->cache||!p->host_heads||!p->families||!p->predict)abort(); /* запуск без базовых таблиц не имеет смысла */
}
void dpi_picker_free(struct dpi_picker *p) {
    for(uint32_t i=0;p->cache&&i<p->cache_buckets;++i)for(struct dpi_cache_entry *c=p->cache[i],*next;c;c=next){next=c->next;free(c);}
    for(uint32_t i=0;p->families&&i<p->family_buckets;++i)for(struct dpi_family_prior *f=p->families[i],*next;f;f=next){next=f->next;free(f);}
    dpi_predict_free(p->predict);
    free(p->cache);free(p->host_heads);free(p->families);memset(p,0,sizeof(*p));
}
bool dpi_picker_set_limits(struct dpi_picker *p,uint64_t cache,uint64_t family,uint64_t predict) {
    if((cache&&cache<DPI_LIMIT_MIN)||(family&&family<DPI_LIMIT_MIN)||(predict&&predict<DPI_LIMIT_MIN))return false;
    p->cache_limit=cache;p->family_limit=family;
    while(cache&&p->cache_count>cache&&p->cache_lru.tail)cache_evict_one(p);
    while(family&&p->family_count>family&&p->family_lru.tail){
        family_remove(p,(struct dpi_family_prior *)((char *)p->family_lru.tail-offsetof(struct dpi_family_prior,lru)));++p->evictions;}
    dpi_predict_set_limit(p->predict,predict);
    return true;
}
void dpi_picker_reset(struct dpi_picker *p) {
    uint64_t cache=p->cache_limit,family=p->family_limit,predict=dpi_predict_limit(p->predict);
    dpi_picker_free(p);dpi_picker_init(p);(void)dpi_picker_set_limits(p,cache,family,predict);
}
void dpi_pick_restore(struct dpi_picker *p,const struct dpi_cache_entry *c) {
    struct dpi_cache_entry *d=entry(p,&c->target),*next=d->next,*host=d->host_next;
    struct dpi_lru_node lru=d->lru;uint64_t used=d->last_used_ms;
    *d=*c;d->next=next;d->host_next=host;d->lru=lru;d->last_used_ms=used;
}
void dpi_pick_observed(struct dpi_picker *p,const struct dpi_target *t,const struct dpi_recipe *r,uint64_t now) {
    struct dpi_cache_entry *c=entry(p,t);c->winner=*r;c->confirmed=false;c->expires_ms=after(now,60000);c->cooldown_ms=now;
    c->learned_until_ms=after(now,DPI_UDP_LEARNED_MS);
    if(!++c->observation_generation)++c->observation_generation;
}
/* Мёртвая запись: победитель, у которого вышли аренда и срок знания, без
 * поиска и паузы; или опыт без победителя, которым неделю не пользовались. */
static bool dead(const struct dpi_picker *p,const struct dpi_cache_entry *c,uint64_t now) {
    if(c->evidence.until_ms>now||c->cooldown_ms>now||c->rechecking||c->trial_started_ms||c->training_rounds)return false;
    for(unsigned i=0;i<DPI_MAX_LEGS;++i)if(p->legs[i].used&&dpi_target_equal(&p->legs[i].target,&c->target))return false;
    if(!c->winner.id){ /* история без победителя живёт неделю после последнего использования */
        return c->last_used_ms&&c->last_used_ms<=now&&now-c->last_used_ms>=DPI_LEARNED_MS;}
    return c->expires_ms<=now&&c->learned_until_ms<=now;
}
void dpi_pick_expire(struct dpi_picker *p, uint64_t now) {
    if(now>p->clock_ms)p->clock_ms=now;
    dpi_predict_expire(p->predict,now);
    for (unsigned i = 0; i < DPI_MAX_LEGS; ++i)
        if (p->legs[i].used && now >= p->legs[i].deadline_ms) p->legs[i].used = false;
    /* Уборка по частям: несколько цепочек за вызов, обход кольцом. */
    for(unsigned n=0,steps=16+p->cache_buckets/4096;n<steps&&p->cache_buckets;++n){
        uint32_t b=p->sweep++&(p->cache_buckets-1);
        for(struct dpi_cache_entry *c=p->cache[b],*next;c;c=next){next=c->next;if(dead(p,c,now))entry_free(p,c);}
    }
    for(unsigned n=0,steps=4+p->family_buckets/4096;n<steps&&p->family_buckets;++n){
        uint32_t b=p->family_sweep++&(p->family_buckets-1);
        for(struct dpi_family_prior *f=p->families[b],*next;f;f=next){next=f->next;if(f->expires_ms<=now)family_remove(p,f);}
    }
}
const struct dpi_cache_entry *dpi_pick_cached(struct dpi_picker *p, const struct dpi_target *t, uint64_t now) {
    struct dpi_cache_entry *c=find(p,t);
    if(!c||c->expires_ms<=now||!c->winner.id)return NULL;
    touch(p,c,now);return c;
}
int dpi_pick_begin(struct dpi_picker *p, const struct dpi_target *t, bool cold,
                   uint64_t started, uint64_t now, const struct dpi_recipe *recipes,
                   unsigned count, struct dpi_leg out[DPI_MAX_LEGS]) {
    dpi_pick_expire(p, now);
    const struct dpi_cache_entry *hit=dpi_pick_cached(p, t, now);
    if (hit && !hit->rechecking) return 0;
    if (now < started || !count || count > DPI_MAX_CANDIDATES || !recipes) return -1;
    uint64_t deadline = after(started, cold ? 10000 : 700);
    if (now >= deadline) return -1;
    unsigned free_slots = 0;
    for (unsigned i = 0; i < DPI_MAX_LEGS; ++i) {
        if (p->legs[i].used && dpi_target_equal(&p->legs[i].target, t)) return -1;
        if (!p->legs[i].used) ++free_slots;
    }
    if (!free_slots) return -1;
    for (unsigned i = 0; i < count; ++i)
        if (!dpi_recipe_valid(&recipes[i], t->proto)) return -1;
    struct dpi_cache_entry *c = entry(p, t);
    /* Same episode: same symptom start, a deadline that never shrinks. */
    bool continuing = c->training_rounds && c->training_rounds < (DPI_MAX_CANDIDATES+1)/2 &&
                      c->training_started_ms == started && deadline >= c->training_deadline_ms;
    if (now < c->cooldown_ms && !continuing) return -1;
    if (continuing) ++c->training_rounds;
    else { c->training_started_ms = started; c->training_deadline_ms = deadline; c->training_rounds = 1; }
    c->cooldown_ms = after(now, 60000); /* no unbounded discovery storm */
    unsigned n = count < free_slots ? count : free_slots;
    unsigned j = 0;
    for (unsigned i = 0; i < DPI_MAX_LEGS && j < n; ++i) {
        if (p->legs[i].used) continue;
        if (++p->next_id == 0) ++p->next_id;
        p->legs[i] = (struct dpi_leg){.id=p->next_id, .target=*t, .recipe=recipes[j], .deadline_ms=deadline, .used=true};
        out[j++] = p->legs[i];
    }
    return (int)n;
}
const struct dpi_recipe *dpi_pick_host_prior(const struct dpi_picker *p,const struct dpi_target *t,uint64_t now) {
    const struct dpi_recipe *exact=dpi_pick_exact_prior(p,t,now);if(exact)return exact;
    if(!t->host[0])return NULL; /* typed UDP experience never crosses endpoints */
    for(const struct dpi_cache_entry *c=p->host_heads[hash_host(p,t)&(p->host_buckets-1)];c;c=c->host_next){
        if(c->used&&(c->expires_ms>now||c->learned_until_ms>now)&&c->winner.id&&c->target.family==t->family&&c->target.proto==t->proto&&c->target.variant==t->variant&&
           c->target.port==t->port&&c->target.path_epoch==t->path_epoch&&!strcmp(c->target.host,t->host))return &c->winner;
    }
    if(denied(p,t))return NULL; /* откат на точный ключ: семейство для этого имени отвергнуто */
    struct family_keys keys;keys_of(t,&keys);
    for(unsigned i=0;i<keys.count;++i){const struct dpi_family_prior *f=family_at(p,t,keys.key[i]);
        if(f&&f->expires_ms>now&&family_ready(f)&&(!f->conflicts||f->suffix[0]!='#'))return &f->winner;}
    return dpi_pick_family_candidate(p,t,now);
}
const struct dpi_recipe *dpi_pick_family_candidate(const struct dpi_picker *p,const struct dpi_target *t,uint64_t now) {
    if(t->proto!=6||t->variant||!t->host[0])return NULL;
    struct dpi_target weak=*t;weak.variant=DPI_TLS_FAMILY_VARIANT;
    if(denied(p,t))return NULL;
    struct family_keys keys;keys_of(t,&keys);
    for(unsigned tier=0;tier<2;++tier)for(unsigned i=0;i<keys.count;++i){
        const struct dpi_family_prior *f=family_at(p,tier?&weak:t,keys.key[i]);
        if(f&&f->expires_ms>now&&family_ready(f)&&!f->conflicts)return &f->winner;
    }
    return NULL;
}
const struct dpi_recipe *dpi_pick_family_trial(struct dpi_picker *p,const struct dpi_target *t,uint64_t now) {
    const struct dpi_recipe *prior=dpi_pick_family_candidate(p,t,now);if(!prior)return NULL;
    unsigned lane=t->family==6?1:0;
    if(p->family_trial_ms[lane]&&now<after(p->family_trial_ms[lane],100))return NULL;
    struct dpi_cache_entry *c=find(p,t);
    if(c&&(c->winner.id||dpi_pick_cooling(p,t,now)||c->rechecking))return NULL;
    uint64_t signature=dpi_recipe_signature(prior);
    if(c)for(unsigned i=0;i<DPI_OUTCOMES;++i)if(c->history.outcomes[i].signature==signature&&
        c->history.outcomes[i].trials>c->history.outcomes[i].successes)return NULL;
    struct dpi_recipe recipe=*prior;c=entry(p,t);c->winner=recipe;c->confirmed=false;
    c->expires_ms=now;c->learned_until_ms=after(now,DPI_TLS_FAMILY_MS);c->trial_started_ms=now?now:1;
    p->family_trial_ms[lane]=now?now:1;++p->stats.family_hits;return &c->winner;
}
const struct dpi_recipe *dpi_pick_exact_prior(const struct dpi_picker *p,const struct dpi_target *t,uint64_t now) {
    const struct dpi_cache_entry *c=find(p,t);if(!c)return NULL;
    return c->winner.id&&(c->expires_ms>now||c->learned_until_ms>now)?&c->winner:NULL;
}
const struct dpi_recipe *dpi_pick_trial_candidate(const struct dpi_picker *p,const struct dpi_target *t,uint64_t now) {
    const struct dpi_cache_entry *c=find(p,t);if(!c||t->proto!=6)return NULL;
    if(!c->winner.id||c->expires_ms>now||c->learned_until_ms<=now||
       now<c->cooldown_ms||(c->trial_started_ms&&now<after(c->trial_started_ms,DPI_RECHECK_MS)))return NULL;
    return &c->winner;
}
const struct dpi_recipe *dpi_pick_trial(struct dpi_picker *p,const struct dpi_target *t,uint64_t now) {
    if(!dpi_pick_trial_candidate(p,t,now))return NULL;
    struct dpi_cache_entry *c=find(p,t);
    c->trial_started_ms=now?now:1;return &c->winner;
}
int dpi_pick_result(struct dpi_picker *p, uint32_t id, const struct dpi_probe_result *r, uint64_t now) {
    if(r->progress_only)return 0;
    for (unsigned i = 0; i < DPI_MAX_LEGS; ++i) {
        struct dpi_leg *leg = &p->legs[i];
        if (!leg->used || leg->id != id) continue;
        leg->used = false;
        bool timely_tls=r->handshake_only&&r->handshake_ms&&r->handshake_ms<leg->deadline_ms;
        if ((now >= leg->deadline_ms&&!timely_tls) || !r->modification_applied ||
            (!r->exchange_ok && !((leg->target.proto==6||(leg->target.proto==17&&leg->target.variant<=2))&&r->tls_exchange_ok)) || !(r->certificate_ok||(leg->target.proto==17&&leg->target.variant==3&&r->reply_correlated))) return 0;
        struct dpi_cache_entry *c = entry(p, &leg->target);
        if(now>p->clock_ms)p->clock_ms=now;
        if(c->predicted_signature){ /* точность предсказания: первый кандидат оказался рабочим или нет */
            if(c->predicted_signature==dpi_recipe_signature(&leg->recipe))++p->stats.prediction_hits;else ++p->stats.prediction_misses;
            c->predicted_signature=0;}
        /* A re-test that passes keeps an earlier confirmation of the same winner. */
        bool keep = c->confirmed && c->expires_ms > now && recipe_equal(&c->winner, &leg->recipe);
        c->winner = leg->recipe; c->rechecking = false; c->exhaustions = 0;
        c->learned_until_ms=after(now,leg->target.variant>=3?DPI_UDP_LEARNED_MS:keep?DPI_LEARNED_MS:DPI_TLS_LEARNED_MS);
        if (!keep) { c->confirmed = false; c->expires_ms = after(now, DPI_PROVISIONAL_MS); }
        for (unsigned j = 0; j < DPI_MAX_LEGS; ++j) {
            if (p->legs[j].used && dpi_target_equal(&p->legs[j].target, &leg->target)) {
                c->backup = p->legs[j].recipe; /* candidate, not proven backup */
                p->legs[j].used = false; /* adapter must cancel sibling sockets */
            }
        }
        return 1;
    }
    return 0;
}
/* Suffixes are performance priors, never a wildcard permission to modify.
 * No public-suffix/security-boundary assumption is made here. */
static const char *label_before(const char *host,const char *dot) {
    const char *start=dot;while(start>host&&start[-1]!='.')--start;
    return start;
}
/* Without a public-suffix list, a two-letter country TLD under a common
 * registry label (co.uk, com.br, ne.jp) needs one more label. */
static bool registry_label(const char *label,size_t n) {
    static const char *const generic[]={"ac","co","com","edu","go","gob","gov","mil","ne","net","or","org"};
    for(unsigned i=0;i<sizeof(generic)/sizeof(*generic);++i)if(strlen(generic[i])==n&&!memcmp(generic[i],label,n))return true;
    return false;
}
static const char *suffix(const char *host) {
    const char *last=strrchr(host,'.');if(!last||last==host||!last[1])return NULL;
    const char *before=label_before(host,last);
    if(strlen(last+1)==2&&registry_label(before,(size_t)(last-before))){
        if(before==host)return NULL;
        before=label_before(host,before-1);
    }
    return before;
}
/* Ключ семейства: eTLD+1, известная группа сервисов или общий путь сети.
 * Группа и путь начинаются с @ и #, поэтому не пересекаются с именами. */
static const char *const group_google[]={"googlevideo.com","youtube.com","ytimg.com","ggpht.com","youtu.be","gvt1.com","youtube-nocookie.com",NULL};
static const char *const group_discord[]={"discord.com","discordapp.com","discord.gg","discord.media","discordapp.net","discordcdn.com",NULL};
static const char *const group_telegram[]={"telegram.org","t.me","telegra.ph","telesco.pe","cdn-telegram.org","tdesktop.com",NULL};
static const char *const group_meta[]={"facebook.com","fbcdn.net","instagram.com","cdninstagram.com","whatsapp.com","whatsapp.net","fb.com",NULL};
static const char *const group_twitter[]={"twitter.com","x.com","twimg.com","t.co",NULL};
static const char *const group_netflix[]={"netflix.com","nflxvideo.net","nflximg.net","nflxext.com","nflxso.net",NULL};
static const char *const group_spotify[]={"spotify.com","scdn.co","spotifycdn.com",NULL};
static const char *const group_tiktok[]={"tiktok.com","tiktokcdn.com","tiktokv.com","byteoversea.com","ibytedtos.com",NULL};
static const char *const group_twitch[]={"twitch.tv","ttvnw.net","jtvnw.net","twitchcdn.net",NULL};
static const struct { const char *key; const char *const *domains; } service_groups[]={
    {"@google-video",group_google},{"@discord",group_discord},{"@telegram",group_telegram},{"@meta",group_meta},
    {"@twitter",group_twitter},{"@netflix",group_netflix},{"@spotify",group_spotify},{"@tiktok",group_tiktok},{"@twitch",group_twitch}};
static const char *service_key(const char *host) {
    size_t length=strlen(host);
    for(unsigned g=0;g<sizeof(service_groups)/sizeof(*service_groups);++g)
        for(const char *const *d=service_groups[g].domains;*d;++d){
            size_t n=strlen(*d);
            if(length==n&&!memcmp(host,*d,n))return service_groups[g].key;
            if(length>n&&host[length-n-1]=='.'&&!memcmp(host+length-n,*d,n))return service_groups[g].key;
        }
    return NULL;
}
/* Путь сети — подсеть назначения /24 или /48: один CDN и один маршрут DPI. */
static bool path_key(const struct dpi_target *t,char out[16]) {
    if(t->family==4)snprintf(out,16,"#4:%02x%02x%02x",t->address[0],t->address[1],t->address[2]);
    else if(t->family==6)snprintf(out,16,"#6:%02x%02x%02x%02x%02x%02x",t->address[0],t->address[1],t->address[2],t->address[3],t->address[4],t->address[5]);
    else return false;
    return true;
}
bool dpi_family_key_valid(const char *key) {
    if(key[0]=='@'){for(unsigned g=0;g<sizeof(service_groups)/sizeof(*service_groups);++g)if(!strcmp(key,service_groups[g].key))return true;return false;}
    if(key[0]=='#'){
        size_t digits=key[1]=='4'?6:key[1]=='6'?12:0;
        if(!digits||key[2]!=':'||strlen(key+3)!=digits)return false;
        for(size_t i=3;key[i];++i)if(!((key[i]>='0'&&key[i]<='9')||(key[i]>='a'&&key[i]<='f')))return false;
        return true;
    }
    const char *s=suffix(key);return s&&!strcmp(s,key);
}
/* Семья готова служить соседям: путь сети (#…) — после DPI_SUBNET_QUORUM
 * подтверждённых имён, остальные ключи — после DPI_FAMILY_MEMBERS. */
static bool family_ready(const struct dpi_family_prior *f) {
    return f->members>=(f->suffix[0]=='#'?DPI_SUBNET_QUORUM:DPI_FAMILY_MEMBERS);
}
/* Ключи цели от точного к общему: eTLD+1, группа сервисов, путь сети. Только
 * TCP/TLS: у QUIC и UDP свой опыт и свои правила переноса. */
static void keys_of(const struct dpi_target *t,struct family_keys *k) {
    k->count=0;
    if(t->proto!=6||!t->host[0])return;
    const char *s=suffix(t->host);
    if(s&&s!=t->host)strcpy(k->key[k->count++],s);
    const char *g=service_key(t->host);if(g)strcpy(k->key[k->count++],g);
    if(path_key(t,k->key[k->count]))++k->count;
}
static struct dpi_family_prior *family_at(const struct dpi_picker *p,const struct dpi_target *t,const char *key) {
    return family_find(p,t->family,t->proto,t->variant,t->port,t->path_epoch,key);
}
/* Точное семейство по eTLD+1, как раньше: свёртка снимка опирается только на него. */
static struct dpi_family_prior *family_for(const struct dpi_picker *p,const struct dpi_target *t) {
    const char *s=suffix(t->host);
    return s?family_find(p,t->family,t->proto,t->variant,t->port,t->path_epoch,s):NULL;
}
/* Существующая запись по ключу или новая, пустая, с этим ключом. */
static struct dpi_family_prior *family_open(struct dpi_picker *p,uint8_t family,uint8_t proto,uint8_t variant,uint16_t port,uint32_t epoch,const char *key) {
    struct dpi_family_prior *f=family_find(p,family,proto,variant,port,epoch,key);if(f){family_touch(p,f);return f;}
    struct dpi_family_prior seed={.used=true,.family=family,.proto=proto,.variant=variant,.port=port,.epoch=epoch};
    strcpy(seed.suffix,key);
    f=family_make(p,&seed);if(f)return f;
    family_scratch=seed;return &family_scratch;
}
/* Очистка записи с сохранением места в цепочке. */
static void family_clear(struct dpi_family_prior *f) {struct dpi_family_prior *next=f->next;struct dpi_lru_node lru=f->lru;memset(f,0,sizeof(*f));f->next=next;f->lru=lru;}
static bool discovery_recipe(const struct dpi_recipe *r) {
    return dpi_recipe_valid(r,17)&&
        ((r->count==1&&(r->mods[0].kind==DPI_MOD_FAKE_STUN||
         (r->mods[0].kind==DPI_MOD_FAKE_QUIC&&r->mods[0].position!=DPI_UDP_RAW_DEFAULT620)))||
         (r->count==2&&r->mods[0].kind==DPI_MOD_FAKE_STUN&&r->mods[1].kind==DPI_MOD_FAKE_QUIC));
}
bool dpi_pick_family_restore(struct dpi_picker *p,const struct dpi_family_prior *f) {
    bool discovery=f->proto==17&&f->variant==4&&f->port==1&&!strcmp(f->suffix,"discord-discovery");
    if(!f->used||(!discovery&&(!dpi_family_key_valid(f->suffix)||(f->proto!=6&&(f->suffix[0]=='@'||f->suffix[0]=='#'))))||f->members>DPI_FAMILY_MEMBERS||
       f->conflicts>DPI_FAMILY_MEMBERS+1||!f->winner.id||!f->port||
       (f->family!=4&&f->family!=6)||
       !((f->proto==6&&(!f->variant||f->variant==DPI_TLS_FAMILY_VARIANT))||(f->proto==17&&(f->variant==1||f->variant==2))||discovery)||
       !dpi_recipe_valid(&f->winner,f->proto)||(discovery&&!discovery_recipe(&f->winner)))return false;
    for(unsigned i=0;i<f->members;++i){
        for(unsigned j=0;j<i;++j)if(f->member_hash[i]==f->member_hash[j])return false;
        for(unsigned j=0;j<f->conflicts;++j)if(f->member_hash[i]==f->conflict_hash[j])return false;
    }
    for(unsigned i=0;i<f->conflicts;++i)for(unsigned j=0;j<i;++j)
        if(f->conflict_hash[i]==f->conflict_hash[j])return false;
    struct dpi_family_prior *x=family_open(p,f->family,f->proto,f->variant,f->port,f->epoch,f->suffix);
    struct dpi_family_prior *next=x->next;struct dpi_lru_node lru=x->lru;*x=*f;x->next=next;x->lru=lru;x->used=true;return true;
}
static uint64_t discovery_member(const struct dpi_target *t) {
    uint64_t h=UINT64_C(14695981039346656037);
    for(unsigned i=0;i<16;++i)h=(h^t->address[i])*UINT64_C(1099511628211);
    h=(h^(t->port>>8))*UINT64_C(1099511628211);return (h^(t->port&255u))*UINT64_C(1099511628211);
}
static struct dpi_family_prior *discovery_slot(struct dpi_picker *p,const struct dpi_target *t) {
    return family_find(p,t->family,17,4,1,t->path_epoch,"discord-discovery");
}
const struct dpi_recipe *dpi_pick_discovery_prior(const struct dpi_picker *p,const struct dpi_target *t,uint64_t now) {
    if(t->proto!=17||t->variant!=4)return NULL;
    const struct dpi_family_prior *f=family_find(p,t->family,17,4,1,t->path_epoch,"discord-discovery");
    if(f&&f->expires_ms>now&&f->members>=DPI_DISCOVERY_QUORUM&&f->conflicts<DPI_DISCOVERY_QUORUM)return &f->winner;
    return NULL;
}
void dpi_pick_discovery_learn(struct dpi_picker *p,const struct dpi_target *t,const struct dpi_recipe *r,uint64_t now) {
    if(t->proto!=17||t->variant!=4||!t->port||(t->family!=4&&t->family!=6)||!discovery_recipe(r))return;
    struct dpi_family_prior *f=discovery_slot(p,t);
    uint64_t hash=discovery_member(t);
    if(f&&f->expires_ms>now&&dpi_recipe_signature(&f->winner)!=dpi_recipe_signature(r)){
        for(unsigned i=0;i<f->members;++i)if(f->member_hash[i]==hash){f->member_hash[i]=f->member_hash[--f->members];break;}
        if(f->conflicts<DPI_DISCOVERY_QUORUM)return;
        f->expires_ms=now;
    }
    if(!f)f=family_open(p,t->family,17,4,1,t->path_epoch,"discord-discovery");
    if(!f->winner.id||f->expires_ms<=now){
        family_clear(f);f->used=true;f->family=t->family;f->proto=17;f->variant=4;f->port=1;f->epoch=t->path_epoch;
        strcpy(f->suffix,"discord-discovery");f->winner=*r;}
    for(unsigned i=0;i<f->conflicts;++i)if(f->conflict_hash[i]==hash){f->conflict_hash[i]=f->conflict_hash[--f->conflicts];break;}
    bool seen=false;for(unsigned i=0;i<f->members;++i)if(f->member_hash[i]==hash)seen=true;
    if(!seen&&f->members<DPI_FAMILY_MEMBERS)f->member_hash[f->members++]=hash;
    f->expires_ms=after(now,DPI_UDP_LEARNED_MS);
}
void dpi_pick_discovery_failed(struct dpi_picker *p,const struct dpi_target *t,const struct dpi_recipe *r,uint64_t now) {
    if(t->proto!=17||t->variant!=4||!discovery_recipe(r))return;
    struct dpi_family_prior *f=discovery_slot(p,t);
    if(!f||f->expires_ms<=now||dpi_recipe_signature(&f->winner)!=dpi_recipe_signature(r))return;
    uint64_t hash=discovery_member(t);for(unsigned i=0;i<f->members;++i)if(f->member_hash[i]==hash)return;
    for(unsigned i=0;i<f->conflicts;++i)if(f->conflict_hash[i]==hash)return;
    if(f->conflicts<DPI_FAMILY_MEMBERS+1)f->conflict_hash[f->conflicts++]=hash;
}
static uint64_t host_hash(const char *host) {
    uint64_t hash=UINT64_C(14695981039346656037);
    for(size_t i=0;host[i];++i)hash=(hash^(unsigned char)host[i])*UINT64_C(1099511628211);
    return hash;
}
static void family_confirm_key(struct dpi_picker *p,const struct dpi_target *t,const char *key,const struct dpi_recipe *r,uint64_t now) {
    struct dpi_family_prior *f=family_open(p,t->family,t->proto,t->variant,t->port,t->path_epoch,key);
    uint64_t hash=host_hash(t->host);
    bool live=f->winner.id&&f->expires_ms>now;
    if(live&&dpi_recipe_signature(&f->winner)!=dpi_recipe_signature(r)){
        /* One dissenting host does not erase the agreeing ones. The prior
         * flips only when dissent outnumbers its members. A dissenter that
         * was a member no longer counts for the old winner. */
        for(unsigned i=0;i<f->members;++i)if(f->member_hash[i]==hash){f->member_hash[i]=f->member_hash[--f->members];break;}
        bool seen=false;for(unsigned i=0;i<f->conflicts;++i)if(f->conflict_hash[i]==hash)seen=true;
        if(!seen&&f->conflicts<DPI_FAMILY_MEMBERS+1)f->conflict_hash[f->conflicts++]=hash;
        if(f->conflicts<=f->members)return;
        live=false;
    }
    if(!live){
        family_clear(f);f->used=true;f->family=t->family;f->proto=t->proto;f->variant=t->variant;f->port=t->port;f->epoch=t->path_epoch;
        strcpy(f->suffix,key);f->winner=*r;}
    for(unsigned i=0;i<f->conflicts;++i)if(f->conflict_hash[i]==hash){
        f->conflict_hash[i]=f->conflict_hash[--f->conflicts];break;}
    bool seen=false;for(unsigned i=0;i<f->members;++i)if(f->member_hash[i]==hash)seen=true;
    if(!seen&&f->members<DPI_FAMILY_MEMBERS)f->member_hash[f->members++]=hash;
    f->expires_ms=after(now,t->variant==DPI_TLS_FAMILY_VARIANT?DPI_TLS_FAMILY_MS:DPI_LEARNED_MS);
    /* Exact entries stay: the packet path applies only exact winners, so
     * compacting them would expose each known host to a fresh detection. */
}
/* Подтверждение вносит имя во все семейства цели: eTLD+1, группу сервисов и
 * путь сети. Возвращает, было ли куда вносить. */
static bool family_confirm(struct dpi_picker *p,const struct dpi_target *t,const struct dpi_recipe *r,uint64_t now) {
    struct family_keys keys;keys_of(t,&keys);
    for(unsigned i=0;i<keys.count;++i)family_confirm_key(p,t,keys.key[i],r,now);
    return keys.count!=0;
}
bool dpi_pick_tls_learn(struct dpi_picker *p,const struct dpi_target *t,const struct dpi_recipe *r,const struct dpi_probe_result *proof,uint64_t now) {
    if(t->proto!=6||t->variant||proof->progress_only||!proof->modification_applied||!proof->certificate_ok||
       !proof->tls_exchange_ok||proof->failure!=DPI_PROBE_FAILURE_NONE||!dpi_recipe_valid(r,6))return false;
    struct dpi_target weak=*t;weak.variant=DPI_TLS_FAMILY_VARIANT;
    return family_confirm(p,&weak,r,now);
}
static bool denied(const struct dpi_picker *p,const struct dpi_target *t) {
    const struct dpi_cache_entry *c=find(p,t);return c&&c->family_denied;
}
bool dpi_pick_folded(const struct dpi_picker *p,const struct dpi_cache_entry *c,uint64_t now) {
    if(!c->used||!c->confirmed||!c->winner.id||c->rechecking||c->trial_started_ms||
       c->learned_until_ms<=now||c->target.variant>=3)return false;
    uint64_t signature=dpi_recipe_signature(&c->winner);
    for(unsigned i=0;i<DPI_OUTCOMES;++i){const struct dpi_outcome *o=&c->history.outcomes[i];
        if(o->signature==signature&&o->trials>o->successes)return false;
    }
    for(unsigned i=0;i<DPI_MAX_LEGS;++i)if(p->legs[i].used&&dpi_target_equal(&p->legs[i].target,&c->target))return false;
    const struct dpi_family_prior *f=family_for(p,&c->target);
    return f&&f->expires_ms>now&&f->expires_ms>=c->learned_until_ms&&
           f->members>=DPI_FAMILY_MEMBERS&&!f->conflicts&&dpi_recipe_signature(&f->winner)==signature;
}
int dpi_pick_confirm(struct dpi_picker *p, const struct dpi_target *t,
                     uint32_t recipe_id, const struct dpi_probe_result *r, uint64_t now) {
    const struct dpi_cache_entry *found = dpi_pick_cached(p, t, now);
    if (!found || r->progress_only || t->variant>=3 || found->winner.id != recipe_id ||
        !r->modification_applied || !(r->volume_ok||dpi_probe_http_complete(r))) return 0;
    struct dpi_cache_entry *c = entry(p, t);
    c->confirmed = true; c->trial_started_ms=0; c->expires_ms = after(now, 1800000);
    c->learned_until_ms=after(now,DPI_LEARNED_MS);
    /* A large transfer is proven on this exact path; don't generalize a
     * provider's volume cutoff to a subnet or a family of names. */
    if(r->volume_ok)return 1;
    /* Собственное подтверждение имени снимает отказ от семейства, если рецепт семьи тот же. */
    const struct dpi_family_prior *own=family_for(p,t);
    if(!own||dpi_recipe_signature(&own->winner)==dpi_recipe_signature(&c->winner))c->family_denied=false;
    family_confirm(p,t,&c->winner,now);return 1;
}
bool dpi_pick_recheck(struct dpi_picker *p,const struct dpi_target *t,uint64_t now) {
    struct dpi_cache_entry *c=find(p,t);if(!c)return false;
    if(c->expires_ms<=now||(c->recheck_ms&&now<after(c->recheck_ms,DPI_RECHECK_MS)))return false;
    c->rechecking=true;c->recheck_ms=now;c->cooldown_ms=now;c->training_rounds=0;return true;
}
void dpi_pick_exhausted(struct dpi_picker *p,const struct dpi_target *t,uint64_t now) {
    struct dpi_cache_entry *c=entry(p,t);
    if(c->rechecking){c->rechecking=false;c->confirmed=false;c->expires_ms=now;c->learned_until_ms=now;}
    if(c->exhaustions<UINT8_MAX)++c->exhaustions;
    unsigned shift=c->exhaustions>6?5:c->exhaustions-1u;
    uint64_t until=after(now,(uint64_t)60000<<shift);if(until>c->cooldown_ms)c->cooldown_ms=until;
    c->training_rounds=0;
}
bool dpi_pick_renew(struct dpi_picker *p,const struct dpi_target *t,uint32_t recipe_id,uint64_t now) {
    struct dpi_cache_entry *c=find(p,t);if(!c)return false;
    if(c->winner.id!=recipe_id)return false;
    if(c->expires_ms<=now&&(!c->trial_started_ms||now<c->trial_started_ms||
       now-c->trial_started_ms>DPI_RECHECK_MS||c->learned_until_ms<=now))return false;
    c->exhaustions=0;
    uint64_t until=after(now,DPI_PROVISIONAL_MS);if(until>c->expires_ms)c->expires_ms=until;
    return true;
}
void dpi_pick_invalidate(struct dpi_picker *p, const struct dpi_target *t, uint64_t now) {
    struct dpi_cache_entry *c = entry(p, t);
    c->expires_ms = now; c->learned_until_ms=now;c->trial_started_ms=0;c->confirmed = false; c->cooldown_ms = now; c->rechecking = false;
    /* Откат на точный ключ: отказ имени не стирает семейство для остальных, а
     * записывается несогласием этого имени; само имя больше не берёт рецепт
     * семьи, пока не подтвердится само. Рецепт семьи чужой для имени — не повод. */
    struct dpi_target weak=*t;if(t->proto==6&&!t->variant)weak.variant=DPI_TLS_FAMILY_VARIANT;
    struct family_keys keys;keys_of(t,&keys);
    uint64_t hash=host_hash(t->host);
    for(unsigned tier=0;tier<2;++tier)for(unsigned i=0;i<keys.count;++i){
        struct dpi_family_prior *f=family_at(p,tier?&weak:t,keys.key[i]);
        if(!f||(c->winner.id&&dpi_recipe_signature(&f->winner)!=dpi_recipe_signature(&c->winner)))continue;
        for(unsigned m=0;m<f->members;++m)if(f->member_hash[m]==hash){f->member_hash[m]=f->member_hash[--f->members];break;}
        bool seen=false;for(unsigned m=0;m<f->conflicts;++m)if(f->conflict_hash[m]==hash)seen=true;
        if(!seen&&f->conflicts<DPI_FAMILY_MEMBERS+1)f->conflict_hash[f->conflicts++]=hash;
        c->family_denied=true;++p->stats.family_rollbacks;
    }
    for (unsigned i = 0; i < DPI_MAX_LEGS; ++i)
        if (p->legs[i].used && dpi_target_equal(&p->legs[i].target, t)) p->legs[i].used = false;
}

const struct dpi_mod_history *dpi_pick_history(const struct dpi_picker *p,const struct dpi_target *t) {
    const struct dpi_cache_entry *c=find(p,t);return c?&c->history:NULL;
}
void dpi_pick_record_context(struct dpi_picker *p,const struct dpi_target *t,const struct dpi_recipe *r,bool success,bool applied,uint8_t stage,uint8_t caps) {
    if(!applied||!dpi_recipe_valid(r,t->proto)||stage<DPI_STAGE_HANDSHAKE||stage>DPI_STAGE_UDP||caps>7)return;
    struct dpi_cache_entry *c=find(p,t);
    if(c)touch(p,c,0);
    else if(!(c=entry_make(p,t)))return;
    struct dpi_mod_history *h=&c->history;
    dpi_history_record(h,r,stage,caps,success);
    if(p->clock_ms){struct dpi_predict_key key;predict_key(t,c->episode_class,&key);dpi_predict_record(p->predict,&key,r,success,p->clock_ms);}
    if(r->count!=1)return; /* combinations never update component counters */
    unsigned kind=r->mods[0].kind;
    if(h->trials[kind]==UINT16_MAX){h->trials[kind]/=2;h->successes[kind]/=2;}
    ++h->trials[kind];if(success)++h->successes[kind];
}
void dpi_pick_record(struct dpi_picker *p,const struct dpi_target *t,const struct dpi_recipe *r,bool success,bool applied) {
    dpi_pick_record_context(p,t,r,success,applied,t->variant>=3?DPI_STAGE_UDP:DPI_STAGE_BODY,0);
}

bool dpi_pick_cooling(const struct dpi_picker *p,const struct dpi_target *t,uint64_t now) {
    const struct dpi_cache_entry *c=find(p,t);return c&&(now<c->cooldown_ms||
        (c->evidence.reason==DPI_R_TCP_1620&&now<c->evidence.until_ms));
}
void dpi_pick_pause(struct dpi_picker *p,const struct dpi_target *t,uint64_t now) {
    struct dpi_cache_entry *c=entry(p,t);c->cooldown_ms=after(now,60000);c->training_rounds=0;c->rechecking=false;
}

/* Предсказание рабочего. Признаки стабильны между запусками (без соли), чтобы
 * строки переживали снимок; путь сети (epoch) входит в сравнение строк. */
static uint64_t feature_hash(uint64_t h,const void *data,size_t n) {
    const uint8_t *b=data;
    for(size_t i=0;i<n;++i)h=(h^b[i])*FNV_PRIME;
    return h;
}
static void predict_key(const struct dpi_target *t,unsigned klass,struct dpi_predict_key *k) {
    const uint8_t context[]={t->proto,t->variant,(uint8_t)(t->port>>8),(uint8_t)t->port};
    uint64_t base=feature_hash(UINT64_C(14695981039346656037),context,sizeof(context));
    k->epoch=t->path_epoch;
    /* Имя: группа сервисов, иначе eTLD+1, иначе само имя; без имени (STUN) признак пуст. */
    const char *name=NULL;
    if(t->host[0]){name=service_key(t->host);if(!name){name=suffix(t->host);if(!name)name=t->host;}}
    k->key[DPI_FEATURE_SNI]=name?feature_hash(base^1,name,strlen(name)):base^1;
    /* Путь: подсеть назначения, как в семействах; то же, что видит DPI на маршруте. */
    uint8_t prefix[7]={t->family};
    memcpy(prefix+1,t->address,t->family==6?6:3);
    k->key[DPI_FEATURE_PATH]=feature_hash(base^2,prefix,t->family==6?7:4);
    const uint8_t symptom[]={(uint8_t)klass};
    k->key[DPI_FEATURE_CLASS]=feature_hash(base^3,symptom,1);
}
void dpi_pick_note_class(struct dpi_picker *p,const struct dpi_target *t,unsigned failure_class) {
    struct dpi_cache_entry *c=entry(p,t);c->episode_class=(uint8_t)failure_class;c->predicted_signature=0;
}
bool dpi_pick_predict(struct dpi_picker *p,const struct dpi_target *t,struct dpi_recipe *candidates,unsigned count,uint64_t now) {
    if(now>p->clock_ms)p->clock_ms=now;
    struct dpi_cache_entry *c=entry(p,t);
    struct dpi_predict_key key;predict_key(t,c->episode_class,&key);
    int best=dpi_predict_best(p->predict,&key,candidates,count,now);
    if(best<0){++p->stats.prediction_abstained;c->predicted_signature=0;return false;}
    ++p->stats.predictions;c->predicted_signature=dpi_recipe_signature(&candidates[best]);
    if(best>0){struct dpi_recipe first=candidates[best];memmove(candidates+1,candidates,(size_t)best*sizeof(*candidates));candidates[0]=first;}
    return true;
}
unsigned dpi_pick_propose(struct dpi_picker *p,const struct dpi_target *t,struct dpi_recipe *out,unsigned max,uint64_t now) {
    struct dpi_cache_entry *c=entry(p,t);
    struct dpi_predict_key key;predict_key(t,c->episode_class,&key);
    return dpi_predict_collect(p->predict,&key,now,out,max);
}
void dpi_pick_predict_each(const struct dpi_picker *p,dpi_predict_each_fn fn,void *ctx) {dpi_predict_each(p->predict,fn,ctx);}
bool dpi_pick_predict_restore(struct dpi_picker *p,const struct dpi_predict_row *row) {return dpi_predict_restore(p->predict,row);}
