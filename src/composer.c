#include "composer.h"
#include "picker.h"
#include <string.h>

static const struct dpi_recipe yv_tcp[]={
    {.id=DPI_YV08,.count=1,.mods={{.kind=DPI_MOD_HOSTFAKE,.repeats=1,.fooling=DPI_FOOL_TS,.position=DPI_HOST_GOOGLE_TS}}},
    {.id=DPI_YV_SNIEXT_OV1,.count=1,.mods={{.kind=DPI_MOD_SPLIT,.repeats=1,.position=DPI_POS_SNIEXT_OV1,.overlap=1}}},
    {.id=DPI_YV_GOOGLE_681,.count=1,.mods={{.kind=DPI_MOD_SPLIT,.repeats=1,.position=DPI_POS_GOOGLE_1,.overlap=681}}},
    {.id=DPI_YV_ENDHOST,.count=1,.mods={{.kind=DPI_MOD_DISORDER,.repeats=1,.position=DPI_POS_ENDHOST}}}
};
static const struct dpi_recipe discord_tcp={.id=DPI_DISCORD_GOOGLE_652,.count=1,
    .mods={{.kind=DPI_MOD_SPLIT,.repeats=1,.position=DPI_POS_GOOGLE_2,.overlap=652}}};
static const struct dpi_recipe yv_quic={.id=DPI_YV_DEFAULT620,.count=1,
    .mods={{.kind=DPI_MOD_FAKE_QUIC,.repeats=2,.position=DPI_UDP_RAW_DEFAULT620}}};
static const struct dpi_recipe discord_udp[]={
    {.id=DPI_DISCORD_STUN6,.count=1,.mods={{.kind=DPI_MOD_FAKE_STUN,.repeats=6,.position=DPI_UDP_RAW_STUN}}},
    {.id=DPI_DISCORD_DBANK6,.count=1,.mods={{.kind=DPI_MOD_FAKE_QUIC,.repeats=6,.position=DPI_UDP_RAW_DBANK}}}
};
static bool extended_mod(const struct dpi_modification *m) {
    switch(m->kind){
    case DPI_MOD_SPLIT:case DPI_MOD_DISORDER:return m->position>DPI_POS_STUN_1;
    case DPI_MOD_HOSTFAKE:return m->position==DPI_HOST_GOOGLE_TS;
    case DPI_MOD_FAKE_QUIC:case DPI_MOD_FAKE_STUN:return m->position!=DPI_UDP_FRESH;
    default:return false;
    }
}
bool dpi_recipe_extended(const struct dpi_recipe *r) {
    for(unsigned i=0;i<r->count&&i<DPI_MAX_MODS;++i)if(extended_mod(&r->mods[i]))return true;
    return false;
}
static bool same_mod(const struct dpi_modification *a,const struct dpi_modification *b) {
    return a->kind==b->kind&&a->position==b->position&&a->overlap==b->overlap&&
           a->repeats==b->repeats&&a->fooling==b->fooling;
}
static bool extended_valid(const struct dpi_modification *m,uint8_t proto) {
    if(proto==6){
        for(unsigned i=0;i<sizeof(yv_tcp)/sizeof(*yv_tcp);++i)if(same_mod(m,yv_tcp[i].mods))return true;
        return same_mod(m,discord_tcp.mods);
    }
    return proto==17&&(same_mod(m,yv_quic.mods)||same_mod(m,discord_udp[0].mods)||same_mod(m,discord_udp[1].mods));
}
bool dpi_recipe_valid(const struct dpi_recipe *r, uint8_t proto) {
    if (!r->id || !r->count || r->count > DPI_MAX_MODS) return false;
    for (unsigned i=0;i<r->count;++i) {
        const struct dpi_modification *m=&r->mods[i];
        /* Повторы до шести доступны только двум одиночным raw-рецептам. */
        if(extended_mod(m))return r->count==1&&extended_valid(m,proto);
        if ((unsigned)m->kind >= DPI_MOD_KINDS || !m->repeats || m->repeats>4 ||
            m->position>2 || m->overlap>1024 || (m->fooling & ~127u)) return false;
        unsigned ttl=m->fooling&(DPI_FOOL_TTL4|DPI_FOOL_TTL6|DPI_FOOL_TTL8);
        if(ttl&&(!(m->fooling&DPI_FOOL_MD5)||m->kind!=DPI_MOD_FAKE_TLS||(ttl&(ttl-1))))return false;
        if((m->position==2&&m->kind!=DPI_MOD_SPLIT)||(m->overlap>1&&m->kind!=DPI_MOD_SPLIT))return false;
        if(m->overlap&&m->kind!=DPI_MOD_SPLIT&&m->kind!=DPI_MOD_DISORDER)return false;
        if(m->kind==DPI_MOD_IPFRAG&&(r->count!=1||m->fooling||m->position||m->overlap||m->repeats!=1))return false;
        if ((proto==17 && m->kind!=DPI_MOD_FAKE_QUIC&&m->kind!=DPI_MOD_QUIC_SPLIT&&m->kind!=DPI_MOD_QUIC_DISORDER&&m->kind!=DPI_MOD_FAKE_STUN) ||
            (proto==6 && (m->kind==DPI_MOD_FAKE_QUIC||m->kind==DPI_MOD_QUIC_SPLIT||m->kind==DPI_MOD_QUIC_DISORDER||m->kind==DPI_MOD_FAKE_STUN)) || (proto!=6 && proto!=17)) return false;
        if ((m->kind==DPI_MOD_SPLIT || m->kind==DPI_MOD_DISORDER) && (m->fooling || m->repeats!=1)) return false;
        if ((m->kind==DPI_MOD_FAKE_QUIC||m->kind==DPI_MOD_QUIC_SPLIT||m->kind==DPI_MOD_QUIC_DISORDER||m->kind==DPI_MOD_FAKE_STUN)&&
            (m->fooling||m->position||m->overlap))return false;
        if((m->kind==DPI_MOD_QUIC_SPLIT||m->kind==DPI_MOD_QUIC_DISORDER)&&m->repeats!=1)return false;
    }
    return true;
}
static bool domain(const char *host,const char *suffix) {
    size_t n=strlen(host),s=strlen(suffix);
    return n>=s&&!strcmp(host+n-s,suffix)&&(n==s||host[n-s-1]=='.');
}
static bool discord_tcp_target(const struct dpi_target *t) {
    return t->proto==6&&domain(t->host,"discord.media")&&
        (t->port==2053||t->port==2083||t->port==2087||t->port==2096||t->port==8443);
}
bool dpi_discord_udp_port(uint16_t port,bool dbank) {
    return (port>=19294&&port<=19344)||(port>=50000&&port<=(dbank?50099:50100));
}
bool dpi_target_googlevideo(const struct dpi_target *t) {
    return t->port==443&&domain(t->host,"googlevideo.com");
}
bool dpi_recipe_target_allowed(const struct dpi_recipe *r,const struct dpi_target *t) {
    if(!dpi_recipe_extended(r))return true;
    if(!dpi_recipe_valid(r,t->proto))return false;
    const struct dpi_modification *m=r->mods;
    if(t->proto==6)return m->kind==DPI_MOD_SPLIT&&m->position==DPI_POS_GOOGLE_2?
        discord_tcp_target(t):dpi_target_googlevideo(t);
    if(m->position==DPI_UDP_RAW_DEFAULT620)return (t->variant==1||t->variant==2)&&dpi_target_googlevideo(t);
    if(m->position==DPI_UDP_RAW_DBANK)return t->variant==4&&dpi_discord_udp_port(t->port,true);
    return (t->variant==3||t->variant==4)&&dpi_discord_udp_port(t->port,false);
}
unsigned dpi_compose(uint8_t proto, const struct dpi_mod_history *h, struct dpi_recipe out[DPI_MAX_CANDIDATES]) {
    memset(out,0,sizeof(*out)*DPI_MAX_CANDIDATES);
    if (proto==17) {
        out[0]=(struct dpi_recipe){.id=101,.count=1,.mods={{.kind=DPI_MOD_FAKE_QUIC,.repeats=1}}};
        out[1]=(struct dpi_recipe){.id=102,.count=1,.mods={{.kind=DPI_MOD_QUIC_SPLIT,.repeats=1}}};
        out[2]=out[1];out[2].id=103;out[2].mods[0].kind=DPI_MOD_QUIC_DISORDER;
        out[3]=(struct dpi_recipe){.id=104,.count=2,.mods={{.kind=DPI_MOD_FAKE_QUIC,.repeats=1},{.kind=DPI_MOD_QUIC_DISORDER,.repeats=1}}};
        out[4]=out[3];out[4].id=105;out[4].mods[0].repeats=2;
        out[5]=out[0];out[5].id=106;out[5].mods[0].repeats=2;
        return 6;
    }
    if (proto!=6) return 0;
    const enum dpi_mod_kind order[]={DPI_MOD_SPLIT,DPI_MOD_DISORDER,DPI_MOD_FAKE_TLS,DPI_MOD_HOSTFAKE};
    for (unsigned i=0;i<4;++i) {
        out[i]=(struct dpi_recipe){.id=i+1,.count=1,.mods={{.kind=order[i],.repeats=1}}};
        if (order[i]==DPI_MOD_FAKE_TLS || order[i]==DPI_MOD_HOSTFAKE) out[i].mods[0].fooling=DPI_FOOL_MD5;
        if(order[i]==DPI_MOD_HOSTFAKE)out[i].mods[0].position=1;
    }
    /* Explicit interaction trial, not an opaque preset. Compare to both parents. */
    out[4]=(struct dpi_recipe){.id=5,.count=2,.mods={{.kind=DPI_MOD_FAKE_TLS,.repeats=1,.fooling=DPI_FOOL_MD5},{.kind=DPI_MOD_SPLIT,.repeats=1}}};
    out[5]=out[4];out[5].id=6;out[5].mods[0].repeats=2;
    out[6]=(struct dpi_recipe){.id=7,.count=1,.mods={{.kind=DPI_MOD_SPLIT,.repeats=1,.overlap=681,.position=2}}};
    out[7]=(struct dpi_recipe){.id=8,.count=1,.mods={{.kind=DPI_MOD_DISORDER,.repeats=1,.overlap=1}}};
    out[8]=(struct dpi_recipe){.id=9,.count=2,.mods={{.kind=DPI_MOD_FAKE_TLS,.repeats=1,.fooling=DPI_FOOL_MD5},{.kind=DPI_MOD_HOSTFAKE,.repeats=1,.fooling=DPI_FOOL_MD5,.position=1}}};
    out[9]=out[8];out[9].id=10;out[9].mods[0].fooling=DPI_FOOL_TS;
    dpi_compose_rank(h,DPI_STAGE_BODY,0,out,DPI_POOL_SIZE);
    return DPI_POOL_SIZE;
}
unsigned dpi_recipe_group(const struct dpi_recipe *r) {
    bool split=false,disorder=false,fake=false,host=false,frag=false,quic_fake=false,quic_split=false,quic_disorder=false,stun=false;
    for(unsigned i=0;i<r->count&&i<DPI_MAX_MODS;++i)switch(r->mods[i].kind){
        case DPI_MOD_SPLIT:split=true;break;
        case DPI_MOD_DISORDER:disorder=true;break;
        case DPI_MOD_FAKE_TLS:fake=true;break;
        case DPI_MOD_HOSTFAKE:host=true;break;
        case DPI_MOD_IPFRAG:frag=true;break;
        case DPI_MOD_FAKE_QUIC:quic_fake=true;break;
        case DPI_MOD_QUIC_SPLIT:quic_split=true;break;
        case DPI_MOD_QUIC_DISORDER:quic_disorder=true;break;
        case DPI_MOD_FAKE_STUN:stun=true;break;
        default:break;
    }
    if(stun)return quic_fake?DPI_GROUP_STUN_QUIC:DPI_GROUP_STUN;
    if(quic_fake)return quic_split||quic_disorder?DPI_GROUP_QUIC_COMBO:DPI_GROUP_QUIC_FAKE;
    if(quic_split)return DPI_GROUP_QUIC_SPLIT;
    if(quic_disorder)return DPI_GROUP_QUIC_DISORDER;
    if(frag)return DPI_GROUP_IPFRAG;
    if(fake&&host)return DPI_GROUP_FAKE_HOSTFAKE;
    if(fake&&disorder)return DPI_GROUP_FAKE_DISORDER;
    if(fake&&split)return DPI_GROUP_FAKE_SPLIT;
    if(host)return DPI_GROUP_HOSTFAKE;
    if(fake)return DPI_GROUP_FAKE;
    if(disorder)return DPI_GROUP_DISORDER;
    return split?DPI_GROUP_SPLIT:DPI_GROUP_NONE;
}
unsigned dpi_group_score(const struct dpi_mod_history *h,unsigned stage,unsigned group) {
    if(!h||stage<DPI_STAGE_HANDSHAKE||stage>DPI_STAGE_UDP||group>=DPI_GROUPS||h->group_ok[stage][group]>h->group_tries[stage][group])return 500;
    return ((unsigned)h->group_ok[stage][group]+1u)*1000u/((unsigned)h->group_tries[stage][group]+2u);
}
uint64_t dpi_recipe_signature(const struct dpi_recipe *r) {
    uint64_t hash=UINT64_C(14695981039346656037);
    hash=(hash^r->count)*UINT64_C(1099511628211);
    for(unsigned i=0;i<r->count&&i<DPI_MAX_MODS;++i){const struct dpi_modification *m=&r->mods[i];
        const unsigned values[]={(unsigned)m->kind,m->repeats,m->fooling,m->position,m->overlap};
        for(unsigned j=0;j<5;++j)for(unsigned byte=0;byte<4;++byte)
            hash=(hash^((values[j]>>(byte*8))&255u))*UINT64_C(1099511628211);
    }
    return hash?hash:1;
}
void dpi_history_record(struct dpi_mod_history *h,const struct dpi_recipe *r,uint8_t stage,uint8_t caps,bool success) {
    if(!h||!r->count||r->count>DPI_MAX_MODS||stage<DPI_STAGE_HANDSHAKE||stage>DPI_STAGE_UDP||caps>7)return;
    uint64_t signature=dpi_recipe_signature(r);struct dpi_outcome *slot=&h->outcomes[0];
    for(unsigned i=0;i<DPI_OUTCOMES;++i){struct dpi_outcome *x=&h->outcomes[i];
        if(x->signature==signature&&x->stage==stage&&x->capabilities==caps){slot=x;break;}
        if((!x->signature&&slot->signature)||(x->signature&&slot->signature&&x->successes<slot->successes))slot=x;
    }
    if(slot->signature!=signature||slot->stage!=stage||slot->capabilities!=caps)
        *slot=(struct dpi_outcome){.signature=signature,.stage=stage,.capabilities=caps};
    if(slot->trials==UINT16_MAX){slot->trials/=2;slot->successes/=2;}
    ++slot->trials;if(success)++slot->successes;
    unsigned group=dpi_recipe_group(r);
    if(group){
        if(h->group_tries[stage][group]==UINT16_MAX){h->group_tries[stage][group]/=2;h->group_ok[stage][group]/=2;}
        ++h->group_tries[stage][group];if(success)++h->group_ok[stage][group];
    }
}
/* Прямой опыт рецепта: число проб на этой стадии, оценка — в *score. */
static unsigned outcome_direct(const struct dpi_mod_history *h,const struct dpi_recipe *r,uint8_t stage,uint8_t caps,unsigned *score) {
    unsigned successes=0,trials=0;uint64_t signature=dpi_recipe_signature(r);
    if(h)for(unsigned i=0;i<DPI_OUTCOMES;++i){const struct dpi_outcome *x=&h->outcomes[i];
        if(x->signature!=signature||x->capabilities!=caps||x->successes>x->trials)continue;
        if(x->stage==stage){successes+=x->successes;trials+=x->trials;}
        /* Body success proves handshake too, but a body failure does not
         * prove that the handshake modification failed. */
        else if(stage==DPI_STAGE_HANDSHAKE&&x->stage==DPI_STAGE_BODY&&x->successes){successes+=x->successes;trials+=x->successes;}
    }
    *score=(successes+1u)*1000u/(trials+2u);
    return trials;
}
static unsigned outcome_score(const struct dpi_mod_history *h,const struct dpi_recipe *r,uint8_t stage,uint8_t caps) {
    unsigned score;
    if(outcome_direct(h,r,stage,caps,&score))return score;
    /* Успех соседнего рецепта семейства другого параметра (badseq вместо MD5)
     * не повышает рецепт без собственного опыта; неудачи семейства — понижают. */
    unsigned group=dpi_group_score(h,stage,dpi_recipe_group(r));
    return group<500?group:500;
}
/* Порядок: оценка (опыт рецепта, иначе опыт его семейства), затем по кругу по
 * семействам — сначала представитель каждого, потом вторые члены и так далее.
 * Члены семейства не отбрасываются: после представителей идёт перебор внутри. */
void dpi_compose_rank(const struct dpi_mod_history *h,uint8_t stage,uint8_t caps,struct dpi_recipe *out,unsigned count) {
    if(!h||count>DPI_MAX_CANDIDATES)return;
    for(unsigned i=1;i<count;++i){struct dpi_recipe r=out[i];unsigned score=outcome_score(h,&r,stage,caps),j=i;
        while(j&&outcome_score(h,&out[j-1],stage,caps)<score){out[j]=out[j-1];--j;}
        out[j]=r;
    }
    unsigned score[DPI_MAX_CANDIDATES],round[DPI_MAX_CANDIDATES],seen[DPI_GROUPS]={0};
    for(unsigned i=0;i<count;++i){score[i]=outcome_score(h,&out[i],stage,caps);
        unsigned g=dpi_recipe_group(&out[i]);round[i]=g?seen[g]++:0;}
    /* Стабильная вставка по (оценка убыванию, круг возрастанию). */
    for(unsigned i=1;i<count;++i){struct dpi_recipe r=out[i];unsigned s=score[i],k=round[i],j=i;
        while(j&&(score[j-1]<s||(score[j-1]==s&&round[j-1]>k))){out[j]=out[j-1];score[j]=score[j-1];round[j]=round[j-1];--j;}
        out[j]=r;score[j]=s;round[j]=k;
    }
}
unsigned dpi_compose_udp(uint8_t variant,const struct dpi_mod_history *history,struct dpi_recipe out[DPI_MAX_CANDIDATES]) {
    if(variant==1||variant==2)return dpi_compose(17,history,out);
    memset(out,0,sizeof(*out)*DPI_MAX_CANDIDATES);if(variant!=3&&variant!=4)return 0;
    out[0]=(struct dpi_recipe){.id=201,.count=1,.mods={{.kind=DPI_MOD_FAKE_STUN,.repeats=1}}};
    out[1]=out[0];out[1].id=202;out[1].mods[0].repeats=2;
    if(variant==4){
        out[3]=out[1];out[1]=out[0];
        out[1].id=204;out[1].mods[0].repeats=4;
        out[2]=(struct dpi_recipe){.id=203,.count=1,.mods={{.kind=DPI_MOD_FAKE_QUIC,.repeats=3}}};
        out[0]=(struct dpi_recipe){.id=205,.count=2,.mods={{.kind=DPI_MOD_FAKE_STUN,.repeats=2},{.kind=DPI_MOD_FAKE_QUIC,.repeats=3}}};
        return 4;
    }
    return 2;
}
/* У профильного пула номера в таблице — порядок при равной оценке.
 * Чередование семейств здесь сдвинуло бы второй QUIC fake за split/disorder. */
static void rank_profile(const struct dpi_mod_history *h,uint8_t stage,uint8_t caps,
                         struct dpi_recipe *out,unsigned count) {
    if(!h)return;
    for(unsigned i=1;i<count;++i){
        struct dpi_recipe r=out[i];unsigned score;
        (void)outcome_direct(h,&r,stage,caps,&score);
        unsigned j=i;
        while(j){
            unsigned prev;(void)outcome_direct(h,&out[j-1],stage,caps,&prev);
            if(prev>=score)break;
            out[j]=out[j-1];--j;
        }
        out[j]=r;
    }
}
unsigned dpi_compose_target(const struct dpi_target *t,const struct dpi_mod_history *h,uint8_t stage,uint8_t caps,
                            struct dpi_recipe out[DPI_MAX_CANDIDATES]) {
    unsigned n=t->proto==17?dpi_compose_udp(t->variant,NULL,out):dpi_compose(t->proto,NULL,out);
    if(t->proto==6&&dpi_target_googlevideo(t)){
        struct dpi_recipe disorder=out[1];
        memmove(out+6,out+2,(n-2)*sizeof(*out));
        out[5]=out[0];
        out[0]=disorder;memcpy(out+1,yv_tcp,sizeof(yv_tcp));n+=4;
    }else if(discord_tcp_target(t)){
        memmove(out+1,out,n*sizeof(*out));out[0]=discord_tcp;++n;
    }else if(t->proto==17&&(t->variant==1||t->variant==2)&&dpi_target_googlevideo(t)){
        struct dpi_recipe google2=out[5];
        memmove(out+3,out+1,4*sizeof(*out));
        out[1]=yv_quic;out[2]=google2;++n;
    }else if(t->proto==17&&(t->variant==3||t->variant==4)&&dpi_discord_udp_port(t->port,false)){
        struct dpi_recipe legacy[4];memcpy(legacy,out,n*sizeof(*out));
        out[0]=(struct dpi_recipe){.id=201,.count=1,.mods={{.kind=DPI_MOD_FAKE_STUN,.repeats=1}}};
        unsigned j=1;out[j++]=discord_udp[0];
        if(t->variant==4&&dpi_discord_udp_port(t->port,true))out[j++]=discord_udp[1];
        for(unsigned i=t->variant==3?1:0;i<n;++i)out[j++]=legacy[i];
        n=j;
    }else{
        dpi_compose_rank(h,stage,caps,out,n);
        return n;
    }
    rank_profile(h,stage,caps,out,n);
    return n;
}
unsigned dpi_compose_refine(uint16_t failed, struct dpi_recipe *remaining,unsigned count) {
    if(!remaining||count>DPI_MAX_CANDIDATES)return 0;
    unsigned changed=0;
    struct dpi_recipe base[DPI_MAX_CANDIDATES];dpi_compose(6,NULL,base);
    for(unsigned i=0;i<count;++i){
        struct dpi_recipe *r=&remaining[i];
        /* Test a new interaction before increasing an already failed fake's
         * dose. The outcome belongs to the combination, not its components. */
        if(dpi_recipe_signature(r)==dpi_recipe_signature(&base[5])&&(failed&((1u<<2)|(1u<<3)))==((1u<<2)|(1u<<3))){
            *r=(struct dpi_recipe){.id=11,.count=2,.mods={
                {.kind=DPI_MOD_FAKE_TLS,.repeats=1,.fooling=DPI_FOOL_MD5},
                {.kind=DPI_MOD_DISORDER,.repeats=1}}};++changed;
        }else if(dpi_recipe_signature(r)==dpi_recipe_signature(&base[9])&&(failed&((1u<<1)|(1u<<3)))==((1u<<1)|(1u<<3))){
            *r=(struct dpi_recipe){.id=12,.count=2,.mods={
                {.kind=DPI_MOD_FAKE_TLS,.repeats=1,.fooling=DPI_FOOL_TS},
                {.kind=DPI_MOD_SPLIT,.repeats=1}}};++changed;
        }
    }
    return changed;
}
static bool pool_has(const struct dpi_recipe *pool,unsigned count,const struct dpi_recipe *r) {
    uint64_t signature=dpi_recipe_signature(r);
    for(unsigned i=0;i<count;++i)if(dpi_recipe_signature(&pool[i])==signature)return true;
    return false;
}
static bool replace_spare(struct dpi_recipe *pool,unsigned count,unsigned next,
                          const struct dpi_recipe *r,bool interaction) {
    if(pool_has(pool,count,r))return false;
    struct dpi_recipe base[DPI_MAX_CANDIDATES];dpi_compose(6,NULL,base);
    const unsigned spares[]={6,7,9,10};
    for(unsigned k=0;k<sizeof(spares)/sizeof(spares[0]);++k){
        const struct dpi_recipe *expected=&base[spares[k]-1];
        for(unsigned i=next;i<count;++i)if(dpi_recipe_signature(&pool[i])==dpi_recipe_signature(expected)){
            pool[i]=*r;return true;}
    }
    if(interaction){
        struct dpi_recipe ts_split={.id=12,.count=2,.mods={
            {.kind=DPI_MOD_FAKE_TLS,.repeats=1,.fooling=DPI_FOOL_TS},
            {.kind=DPI_MOD_SPLIT,.repeats=1}}};
        for(unsigned i=next;i<count;++i)if(dpi_recipe_signature(&pool[i])==dpi_recipe_signature(&ts_split)){
            pool[i]=*r;return true;}
    }
    return false;
}
unsigned dpi_compose_fooling(uint16_t shapes,uint8_t failed,struct dpi_recipe *pool,unsigned count,unsigned next) {
    if(!pool||count>DPI_MAX_CANDIDATES||next>count||!(failed&DPI_FOOL_MD5))return 0;
    unsigned changed=0;
    struct dpi_recipe seq={.id=13,.count=1,.mods={{.kind=DPI_MOD_FAKE_TLS,.repeats=1,.fooling=DPI_FOOL_BADSEQ}}};
    struct dpi_recipe sum=seq;sum.id=14;sum.mods[0].fooling=DPI_FOOL_BADSUM;
    if(!(failed&DPI_FOOL_BADSEQ))changed+=replace_spare(pool,count,next,&seq,false);
    if(!(failed&DPI_FOOL_BADSUM))changed+=replace_spare(pool,count,next,&sum,false);
    if((failed&(DPI_FOOL_BADSEQ|DPI_FOOL_BADSUM))==(DPI_FOOL_BADSEQ|DPI_FOOL_BADSUM)){
        struct dpi_recipe pair=seq;pair.id=17;pair.mods[0].fooling=DPI_FOOL_BADSEQ|DPI_FOOL_BADSUM;
        if(shapes&(1u<<2)){pair.id=15;pair.count=2;pair.mods[1]=(struct dpi_modification){.kind=DPI_MOD_DISORDER,.repeats=1};}
        else if(shapes&(1u<<1)){pair.id=16;pair.count=2;pair.mods[1]=(struct dpi_modification){.kind=DPI_MOD_SPLIT,.repeats=1};}
        changed+=replace_spare(pool,count,next,&pair,true);
    }
    return changed;
}
/* Explicit modification syntax for packet tests and operator-provided priors.
 * It names individual changes, never imports a complete service preset. */
static int fooling_pair(const char *text,uint8_t *out) {
    uint8_t flags=0;
    while(*text){
        const char *end=strchr(text,'+');size_t n=end?(size_t)(end-text):strlen(text);
        uint8_t flag=0;
        if(n==3&&!memcmp(text,"md5",3))flag=DPI_FOOL_MD5;
        else if(n==2&&!memcmp(text,"ts",2))flag=DPI_FOOL_TS;
        else if(n==6&&!memcmp(text,"badseq",6))flag=DPI_FOOL_BADSEQ;
        else if(n==6&&!memcmp(text,"badsum",6))flag=DPI_FOOL_BADSUM;
        if(!flag||(flags&flag))return -1;
        flags|=flag;
        if(!end)break;
        text=end+1;if(!*text)return -1;
    }
    if(!flags)return -1;
    *out=flags;return 0;
}
int dpi_recipe_parse(const char *text, struct dpi_recipe *out) {
    memset(out,0,sizeof(*out));
    size_t length=strlen(text);if(!length||length>127)return -1;
    char buffer[128];memcpy(buffer,text,length+1);
    char *part=buffer;
    while(part&&*part){
        if(out->count==DPI_MAX_MODS)return -1;
        char *next=strchr(part,',');if(next){*next=0;++next;if(!*next)return -1;}
        struct dpi_modification *m=&out->mods[out->count++];m->repeats=1;
        if(!strcmp(part,"stun-fake"))m->kind=DPI_MOD_FAKE_STUN;
        else if(!strcmp(part,"quic-fake"))m->kind=DPI_MOD_FAKE_QUIC;
        else if(!strcmp(part,"quic-split"))m->kind=DPI_MOD_QUIC_SPLIT;
        else if(!strcmp(part,"quic-disorder"))m->kind=DPI_MOD_QUIC_DISORDER;
        else if(!strcmp(part,"split"))m->kind=DPI_MOD_SPLIT;
        else if(!strcmp(part,"disorder"))m->kind=DPI_MOD_DISORDER;
        else if(!strcmp(part,"split:stun681")){m->kind=DPI_MOD_SPLIT;m->overlap=681;m->position=2;}
        else if(!strcmp(part,"split:ovl1")){m->kind=DPI_MOD_SPLIT;m->overlap=1;}
        else if(!strcmp(part,"disorder:ovl1")){m->kind=DPI_MOD_DISORDER;m->overlap=1;}
        else if(!strcmp(part,"hostfake:md5:ozon")){m->kind=DPI_MOD_HOSTFAKE;m->fooling=DPI_FOOL_MD5;m->position=1;}
        else if(!strcmp(part,"hostfake:md5")){m->kind=DPI_MOD_HOSTFAKE;m->fooling=DPI_FOOL_MD5;}
        else if(!strcmp(part,"hostfake:badseq")){m->kind=DPI_MOD_HOSTFAKE;m->fooling=DPI_FOOL_BADSEQ;}
        else if(!strcmp(part,"hostfake:badsum")){m->kind=DPI_MOD_HOSTFAKE;m->fooling=DPI_FOOL_BADSUM;}
        else if(!strcmp(part,"hostfake:ts")){m->kind=DPI_MOD_HOSTFAKE;m->fooling=DPI_FOOL_TS;}
        else if(!strcmp(part,"ipfrag"))m->kind=DPI_MOD_IPFRAG;
        else if(!strncmp(part,"hostfake:",9)&&strchr(part+9,'+')){
            m->kind=DPI_MOD_HOSTFAKE;if(fooling_pair(part+9,&m->fooling))return -1;
        }
        else if(!strncmp(part,"fake:",5)){
            m->kind=DPI_MOD_FAKE_TLS;const char *f=part+5;
            if(strchr(f,'+')){if(fooling_pair(f,&m->fooling))return -1;}
            else if(!strcmp(f,"md5"))m->fooling=DPI_FOOL_MD5;
            else if(!strcmp(f,"md5:seed")){m->fooling=DPI_FOOL_MD5;m->position=1;}
            else if(!strcmp(f,"md5:ttl4"))m->fooling=DPI_FOOL_MD5|DPI_FOOL_TTL4;
            else if(!strcmp(f,"md5:ttl6"))m->fooling=DPI_FOOL_MD5|DPI_FOOL_TTL6;
            else if(!strcmp(f,"md5:ttl8"))m->fooling=DPI_FOOL_MD5|DPI_FOOL_TTL8;
            else if(!strcmp(f,"md5:seed:ttl4")){m->fooling=DPI_FOOL_MD5|DPI_FOOL_TTL4;m->position=1;}
            else if(!strcmp(f,"md5:seed:ttl6")){m->fooling=DPI_FOOL_MD5|DPI_FOOL_TTL6;m->position=1;}
            else if(!strcmp(f,"md5:seed:ttl8")){m->fooling=DPI_FOOL_MD5|DPI_FOOL_TTL8;m->position=1;}
            else if(!strcmp(f,"badseq"))m->fooling=DPI_FOOL_BADSEQ;
            else if(!strcmp(f,"badsum"))m->fooling=DPI_FOOL_BADSUM;
            else if(!strcmp(f,"ts"))m->fooling=DPI_FOOL_TS;
            else return -1;
        }else return -1;
        part=next;
    }
    uint32_t id=2166136261u;
    for(unsigned i=0;i<out->count;++i){const struct dpi_modification *m=&out->mods[i];
        id=(id^(unsigned)m->kind)*16777619u;id=(id^m->fooling)*16777619u;id=(id^m->repeats)*16777619u;
        if(m->overlap)id=(id^m->overlap)*16777619u;
        if(m->position)id=(id^m->position)*16777619u;}
    out->id=id|0x80000000u;
    uint8_t proto=out->mods[0].kind==DPI_MOD_FAKE_QUIC||out->mods[0].kind==DPI_MOD_QUIC_SPLIT||out->mods[0].kind==DPI_MOD_QUIC_DISORDER||out->mods[0].kind==DPI_MOD_FAKE_STUN?17:6;
    return dpi_recipe_valid(out,proto)?0:-1;
}
