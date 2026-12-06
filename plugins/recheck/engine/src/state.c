#define _GNU_SOURCE
#include "state.h"
#include "backend.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
/* Формат: заголовок "DPI<версия> <время записи>", затем строки записей.
 * Пишется всегда текущая версия; прежние читаются по таблице раскладок
 * (layout_for): одна функция разбора, различия версий названы флагами. */
static bool host_valid(const char *s) {
    if(!*s||strlen(s)>253)return false;
    for(size_t i=0;s[i];++i)if(!((s[i]>='a'&&s[i]<='z')||(s[i]>='0'&&s[i]<='9')||s[i]=='.'||s[i]=='-'))return false;
    return true;
}
static bool expiry_write(uint64_t until,uint64_t mono,uint64_t wall,uint64_t max,uint64_t *out) {
    *out=0;if(until<=mono)return true;
    uint64_t ttl=until-mono;if(ttl>max||wall>UINT64_MAX-ttl)return false;
    *out=wall+ttl;return true;
}
static bool expiry_read(uint64_t value,uint64_t saved,uint64_t wall,uint64_t mono,uint64_t max,bool skew,uint64_t *out) {
    *out=0;if(!value)return true;
    if(value<saved||value-saved>max)return false;
    uint64_t ttl;
    if(skew){ttl=value-saved;if(ttl>DPI_PROVISIONAL_MS)ttl=DPI_PROVISIONAL_MS;}
    else{if(value<=wall)return true;ttl=value-wall;}
    if(mono>UINT64_MAX-ttl)return false;
    *out=mono+ttl;return true;
}
static void recipe_write(FILE *f,const struct dpi_recipe *r) {
    fprintf(f," %u %u",r->id,r->count);
    for(unsigned i=0;i<r->count;++i){const struct dpi_modification *m=&r->mods[i];
        fprintf(f," %u %u %u %u %u",m->kind,m->repeats,m->fooling,m->position,m->overlap);}
}
struct writer { FILE *f;const struct dpi_picker *p;uint64_t mono,wall; };
static void entry_write(void *ctx,const struct dpi_cache_entry *c) {
    struct writer *w=ctx;FILE *f=w->f;const struct dpi_picker *p=w->p;uint64_t mono=w->mono,wall=w->wall;
    if(!c->used||(c->winner.id&&!dpi_backend_supported(&c->winner,c->target.proto))||(!host_valid(c->target.host)&&!(c->target.proto==17&&c->target.variant>=3&&!c->target.host[0])))return;
    struct dpi_evidence ev=c->evidence;
    uint64_t evidence_expiry=0;
    if(!expiry_write(ev.until_ms,mono,wall,DPI_TLS_LEARNED_MS,&evidence_expiry)||!evidence_expiry)
        ev=(struct dpi_evidence){0};
    if(!ev.reason&&dpi_pick_folded(p,c,mono))return;
    unsigned outcomes=0;for(unsigned j=0;j<DPI_OUTCOMES;++j)outcomes+=c->history.outcomes[j].signature!=0;
    if(!c->winner.id&&((!outcomes&&!ev.reason)||c->winner.count||c->confirmed||c->expires_ms>mono))return;
    uint64_t expiry,learned,until=c->learned_until_ms>c->expires_ms?c->learned_until_ms:c->expires_ms;
    if(!c->winner.id&&c->cooldown_ms>until)until=c->cooldown_ms;
    if(!expiry_write(c->expires_ms,mono,wall,1800000,&expiry)||
       !expiry_write(until,mono,wall,c->target.variant>=3?DPI_UDP_LEARNED_MS:c->confirmed?DPI_LEARNED_MS:DPI_TLS_LEARNED_MS,&learned)||(!expiry&&!learned&&!ev.reason))return;
    char ip[INET6_ADDRSTRLEN];if(!inet_ntop(c->target.family==4?AF_INET:AF_INET6,c->target.address,ip,sizeof(ip)))return;
    fprintf(f,"E %" PRIu64 " %u %u %u %u %u %u %s %s",expiry,c->confirmed,c->target.family,c->target.proto,c->target.port,c->target.path_epoch,c->target.variant,ip,c->target.host[0]?c->target.host:"-");
    recipe_write(f,&c->winner);
    for(unsigned j=0;j<DPI_MOD_KINDS;++j)fprintf(f," %u %u",c->history.successes[j],c->history.trials[j]);
    fprintf(f," %" PRIu64,learned);
    if(c->backup.id&&dpi_backend_supported(&c->backup,c->target.proto))recipe_write(f,&c->backup);
    else recipe_write(f,&(struct dpi_recipe){0});
    fprintf(f," %u",outcomes);
    for(unsigned j=0;j<DPI_OUTCOMES;++j){const struct dpi_outcome *o=&c->history.outcomes[j];if(!o->signature)continue;
        fprintf(f," %" PRIu64 " %u %u %u %u",o->signature,o->successes,o->trials,o->stage,o->capabilities);}
    unsigned groups=0;
    for(unsigned st=DPI_STAGE_HANDSHAKE;st<=DPI_STAGE_UDP;++st)for(unsigned g=1;g<DPI_GROUPS;++g)groups+=c->history.group_tries[st][g]!=0;
    fprintf(f," %u %u",c->family_denied?1u:0u,groups); /* флаги записи (1 — семья отвергнута для имени) и итоги по семействам модификаций: семейство стадия успехи пробы */
    for(unsigned st=DPI_STAGE_HANDSHAKE;st<=DPI_STAGE_UDP;++st)for(unsigned g=1;g<DPI_GROUPS;++g)
        if(c->history.group_tries[st][g])fprintf(f," %u %u %u %u",g,st,c->history.group_ok[st][g],c->history.group_tries[st][g]);
    fprintf(f," %u %u %u %" PRIu64 " %" PRIu64 "\n",ev.reason,ev.recipe,ev.status,ev.bytes,evidence_expiry);
}
static void family_write(void *ctx,const struct dpi_family_prior *x) {
    struct writer *w=ctx;FILE *f=w->f;uint64_t expiry;
    if(!x->used||!(dpi_family_key_valid(x->suffix)||(x->proto==17&&x->variant==4&&!strcmp(x->suffix,"discord-discovery")))||!dpi_backend_supported(&x->winner,x->proto)||
       x->members>DPI_FAMILY_MEMBERS||x->conflicts>DPI_FAMILY_MEMBERS+1||
       !expiry_write(x->expires_ms,w->mono,w->wall,DPI_LEARNED_MS,&expiry)||!expiry)return;
    fprintf(f,"F %" PRIu64 " %u %u %u %u %u %s %u %u",expiry,x->family,x->proto,x->variant,x->port,x->epoch,x->suffix,x->members,x->conflicts);
    recipe_write(f,&x->winner);
    for(unsigned j=0;j<x->members;++j)fprintf(f," %" PRIu64,x->member_hash[j]);
    for(unsigned j=0;j<x->conflicts;++j)fprintf(f," %" PRIu64,x->conflict_hash[j]);
    fputc('\n',f);
}
static void predict_write(void *ctx,const struct dpi_predict_row *r) {
    struct writer *w=ctx;uint64_t expiry;
    if(!r->tries||r->ok>r->tries||!expiry_write(r->expires_ms,w->mono,w->wall,DPI_PREDICT_ROW_MS,&expiry)||!expiry)return;
    fprintf(w->f,"P %" PRIu64 " %u %u %" PRIu64 " %" PRIu64 " %u %u",expiry,r->epoch,r->feature,r->key,r->signature,r->ok,r->tries);
    recipe_write(w->f,&r->recipe); /* пустой (0 0) у строки семейства */
    fputc('\n',w->f);
}
static int sync_directory(const char *path) {
    char *copy=strdup(path);if(!copy)return -1;
    char *slash=strrchr(copy,'/');const char *dir=".";
    if(slash){if(slash==copy)copy[1]=0;else *slash=0;dir=copy;}
    int fd=open(dir,O_RDONLY|O_DIRECTORY|O_CLOEXEC),status=fd<0?-1:fsync(fd);
    if(fd>=0)close(fd);
    free(copy);
    return status<0&&errno!=EINVAL&&errno!=EROFS?-1:0; /* не все файловые системы дают fsync каталога */
}
/* The caller chooses flash or runtime storage. Only create the immediate
 * configured parent, without ever redirecting to a different checkpoint. */
static int create_parent(const char *path) {
    char *dir=strdup(path);if(!dir)return -1;
    char *slash=strrchr(dir,'/');
    if(!slash||slash==dir){free(dir);errno=ENOENT;return -1;}
    *slash=0;
    int rc=mkdir(dir,0700),saved=errno;
    free(dir);errno=saved;
    return rc&&saved!=EEXIST?-1:0;
}
int dpi_state_save(const char *path,const struct dpi_picker *p,uint64_t mono,uint64_t wall) {
    size_t length=strlen(path)+16;char *temp=malloc(length);if(!temp){errno=ENOMEM;return -1;}
    snprintf(temp,length,"%s.tmp.XXXXXX",path);
    int fd=mkostemp(temp,O_CLOEXEC);
    if(fd<0&&errno==ENOENT&&!create_parent(path)){
        snprintf(temp,length,"%s.tmp.XXXXXX",path);fd=mkostemp(temp,O_CLOEXEC);
    }
    if(fd<0){free(temp);return -1;}
    FILE *f=fdopen(fd,"w");if(!f){close(fd);unlink(temp);free(temp);return -1;}
    static char buffer[1<<16]; /* записи пишутся потоком, размер файла не ограничен */
    setvbuf(f,buffer,_IOFBF,sizeof(buffer));
    fprintf(f,"DPI9 %" PRIu64 "\n",wall);
    struct writer w={f,p,mono,wall};
    dpi_pick_each(p,entry_write,&w);
    dpi_pick_family_each(p,family_write,&w);
    dpi_pick_predict_each(p,predict_write,&w);
    int status=0;if(fflush(f)||ferror(f)||fsync(fd))status=-1;if(fclose(f))status=-1;
    if(!status&&rename(temp,path))status=-1;
    if(!status&&sync_directory(path))status=-1;
    if(status){int saved=errno;unlink(temp);errno=saved;}
    free(temp);return status;
}
/* Разбор строки: токены — указатели в буфере файла. */
struct cursor { char **t;size_t n,i; };
static bool integer(struct cursor *c,uint64_t limit,uint64_t *out) {
    if(c->i>=c->n)return false;
    char *value=c->t[c->i++];if(!*value||*value=='-'||*value=='+')return false;
    char *end;errno=0;unsigned long long n=strtoull(value,&end,10);if(errno||*end||n>limit)return false;*out=(uint64_t)n;return true;
}
static const char *word(struct cursor *c) {return c->i<c->n?c->t[c->i++]:NULL;}
/* Что менялось от версии к версии. Новая версия — новая строка таблицы и
 * флаг здесь, а не ещё одно условие внутри разбора. */
struct layout {
    unsigned history_kinds; /* пар успех/пробы по видам модификаций */
    bool tagged;     /* строка записи начинается с E (v8) */
    bool overlap;    /* v2: перекрытие у модификации */
    bool variant;    /* v5: вариант цели, UDP */
    bool learned;    /* v6: срок знания и запасной рецепт; строки F */
    bool outcomes;   /* v7: исходы по рецептам, запись без победителя */
    bool evidence;   /* v9: последний исход отдельно от аренды и истории */
    bool groups;     /* v8: флаги записи и группы модификаций */
};
static struct layout layout_for(unsigned version) {
    return (struct layout){
        .history_kinds=version<3?DPI_MOD_IPFRAG:version<4?DPI_MOD_QUIC_SPLIT:version<5?DPI_MOD_FAKE_STUN:DPI_MOD_KINDS,
        .tagged=version>=8,.overlap=version>=2,.variant=version>=5,.learned=version>=6,.outcomes=version>=7,.groups=version>=8,.evidence=version>=9};
}
static bool recipe_read(struct cursor *c,const struct layout *l,uint8_t proto,bool optional,struct dpi_recipe *r) {
    uint64_t n;
    if(!integer(c,UINT32_MAX,&n))return false;
    r->id=(uint32_t)n;
    if(!integer(c,DPI_MAX_MODS,&n))return false;
    r->count=(uint8_t)n;
    if(!r->id||!r->count)return optional&&!r->id&&!r->count;
    for(unsigned j=0;j<r->count;++j){struct dpi_modification *m=&r->mods[j];
        if(!integer(c,DPI_MOD_KINDS-1,&n))return false;
        m->kind=(enum dpi_mod_kind)n;
        /* Размер раскладки DPI9 не меняется. Допустимые пары кода и числа
         * повторов проверяет dpi_backend_supported после разбора. */
        if(!integer(c,DPI_RECIPE_REPEATS_MAX,&n))return false;
        m->repeats=(uint16_t)n;
        if(!integer(c,127,&n))return false;
        m->fooling=(uint8_t)n;
        if(!integer(c,DPI_RECIPE_POSITION_MAX,&n))return false;
        m->position=(uint8_t)n;
        if(l->overlap){if(!integer(c,1024,&n))return false;
        m->overlap=(uint16_t)n;}
    }
    return dpi_backend_supported(r,proto);
}
/* Протокол строки предсказателя не хранится: он следует из видов модификаций. */
static bool recipe_read_any(struct cursor *c,const struct layout *l,struct dpi_recipe *r) {
    struct cursor tcp=*c;struct dpi_recipe candidate={0};
    if(recipe_read(&tcp,l,6,true,&candidate)){*c=tcp;*r=candidate;return true;}
    struct cursor udp=*c;candidate=(struct dpi_recipe){0};
    if(recipe_read(&udp,l,17,true,&candidate)){*c=udp;*r=candidate;return true;}
    return false;
}
static bool family_read(struct cursor *c,const struct layout *l,uint32_t epoch,uint64_t saved,uint64_t wall,uint64_t mono,bool skew,struct dpi_family_prior *f) {
    uint64_t n,expiry;
    if(!integer(c,UINT64_MAX,&expiry)||!expiry_read(expiry,saved,wall,mono,DPI_LEARNED_MS,skew,&f->expires_ms)||f->expires_ms<=mono)return false;
    if(!integer(c,6,&n))return false;
    f->family=(uint8_t)n;
    if(!integer(c,17,&n))return false;
    f->proto=(uint8_t)n;
    if(!integer(c,DPI_TLS_FAMILY_VARIANT,&n))return false;
    f->variant=(uint8_t)n;
    if((f->variant==4||f->variant==DPI_TLS_FAMILY_VARIANT)&&f->expires_ms>mono&&
       f->expires_ms-mono>DPI_TLS_FAMILY_MS)return false;
    if(!integer(c,65535,&n)||!n)return false;
    f->port=(uint16_t)n;
    if(!integer(c,UINT32_MAX,&n)||n!=epoch)return false;
    f->epoch=(uint32_t)n;
    const char *host=word(c);if(!host||strlen(host)>253||!(dpi_family_key_valid(host)||(f->proto==17&&f->variant==4&&!strcmp(host,"discord-discovery"))))return false;strcpy(f->suffix,host);
    if(!integer(c,DPI_FAMILY_MEMBERS,&n))return false;
    f->members=(uint8_t)n;
    if(!integer(c,DPI_FAMILY_MEMBERS+1,&n))return false;
    f->conflicts=(uint8_t)n;
    if(!recipe_read(c,l,f->proto,false,&f->winner))return false;
    for(unsigned i=0;i<f->members;++i)if(!integer(c,UINT64_MAX,&f->member_hash[i]))return false;
    for(unsigned i=0;i<f->conflicts;++i)if(!integer(c,UINT64_MAX,&f->conflict_hash[i]))return false;
    f->used=true;return c->i==c->n;
}
/* Одна запись любой версии; false — строку пропустить, остальные читаются. */
static bool entry_read(struct cursor *cur,const struct layout *l,uint32_t epoch,uint64_t saved,uint64_t wall,uint64_t mono,bool skew,struct dpi_cache_entry *c) {
    uint64_t n,expiry;
    if(!integer(cur,UINT64_MAX,&expiry))return false;
    if(!expiry_read(expiry,saved,wall,mono,1800000,skew,&c->expires_ms))return false;
    if(skew)c->expires_ms=0;
    if(!integer(cur,1,&n))return false;
    c->confirmed=n!=0;
    if(!integer(cur,6,&n)||(n!=4&&n!=6))return false;
    c->target.family=(uint8_t)n;
    if(!integer(cur,17,&n)||(n!=6&&n!=17))return false;
    c->target.proto=(uint8_t)n;
    if(!integer(cur,65535,&n)||!n)return false;
    c->target.port=(uint16_t)n;
    if(!integer(cur,UINT32_MAX,&n)||n!=epoch)return false;
    c->target.path_epoch=(uint32_t)n;
    if(l->variant){if(!integer(cur,4,&n))return false;
    c->target.variant=(uint8_t)n;}
    else if(c->target.proto==17)return false;
    if((c->target.proto==6&&c->target.variant)||(c->target.proto==17&&!c->target.variant))return false;
    const char *ip=word(cur),*host=word(cur);
    if(!ip||!host||(!host_valid(host)&&!(c->target.variant>=3&&!strcmp(host,"-")))||inet_pton(c->target.family==4?AF_INET:AF_INET6,ip,c->target.address)!=1)return false;
    if(c->target.variant<3)strcpy(c->target.host,host);
    else if(strcmp(host,"-"))return false;
    if(!recipe_read(cur,l,c->target.proto,l->outcomes,&c->winner)||
       !dpi_recipe_target_allowed(&c->winner,&c->target))return false;
    for(unsigned j=0;j<l->history_kinds;++j){
        if(!integer(cur,65535,&n))return false;
        c->history.successes[j]=(uint16_t)n;
        if(!integer(cur,65535,&n)||n<c->history.successes[j])return false;
        c->history.trials[j]=(uint16_t)n;
    }
    uint64_t keep=c->target.variant>=3?DPI_UDP_LEARNED_MS:c->confirmed?DPI_LEARNED_MS:DPI_TLS_LEARNED_MS;
    if(l->learned){
        if(!integer(cur,UINT64_MAX,&n)||!expiry_read(n,saved,wall,mono,keep,skew,&c->learned_until_ms)||
           !recipe_read(cur,l,c->target.proto,true,&c->backup))return false;
    }else{
        /* Старые файлы знали только аренду. Опыт восстанавливается по
         * подразумеваемой последней проверке, аренда не оживает. */
        uint64_t old_lease=c->target.variant>=3?60000u:c->confirmed?1800000u:DPI_PROVISIONAL_MS;
        uint64_t delta=keep-old_lease;
        if(!expiry||expiry>UINT64_MAX-delta||!expiry_read(expiry+delta,saved,wall,mono,keep,skew,&c->learned_until_ms))return false;
    }
    uint64_t count=0;
    if(l->outcomes){
        if(!integer(cur,DPI_OUTCOMES,&count))return false;
        for(unsigned j=0;j<count;++j){struct dpi_outcome *o=&c->history.outcomes[j];
            if(!integer(cur,UINT64_MAX,&o->signature)||!o->signature)return false;
            if(!integer(cur,65535,&n))return false;
            o->successes=(uint16_t)n;
            if(!integer(cur,65535,&n)||!n||n<o->successes)return false;
            o->trials=(uint16_t)n;
            if(!integer(cur,DPI_STAGE_UDP,&n)||n<DPI_STAGE_HANDSHAKE)return false;
            o->stage=(uint8_t)n;
            if(!integer(cur,7,&n))return false;
            o->capabilities=(uint8_t)n;
            for(unsigned k=0;k<j;++k)if(c->history.outcomes[k].signature==o->signature&&c->history.outcomes[k].stage==o->stage&&c->history.outcomes[k].capabilities==o->capabilities)return false;
        }
        if(!c->winner.id&&(c->confirmed||c->expires_ms>mono||c->backup.id))return false;
    }
    if(l->groups){
        uint64_t flags;if(!integer(cur,UINT64_MAX,&flags))return false;
        c->family_denied=(flags&1u)!=0;
        uint64_t groups;if(!integer(cur,UINT64_MAX,&groups))return false;
        for(uint64_t j=0;j<groups;++j){uint64_t g,stage,ok,tries;
            if(!integer(cur,UINT64_MAX,&g)||!integer(cur,UINT64_MAX,&stage)||!integer(cur,65535,&ok)||!integer(cur,65535,&tries)||ok>tries)return false;
            if(g&&g<DPI_GROUPS&&stage>=DPI_STAGE_HANDSHAKE&&stage<=DPI_STAGE_UDP){c->history.group_ok[stage][g]=(uint16_t)ok;c->history.group_tries[stage][g]=(uint16_t)tries;} /* семейство из будущей версии пропускается */
        }
    }
    if(l->evidence){
        struct dpi_evidence *e=&c->evidence;
        if(!integer(cur,DPI_R_CONTROL_UNAVAILABLE,&n))return false;
        e->reason=(enum dpi_reason)n;
        if(!integer(cur,UINT32_MAX,&n))return false;
        e->recipe=(uint32_t)n;
        if(!integer(cur,599,&n)||(n&&n<200))return false;
        e->status=(unsigned)n;
        if(!integer(cur,UINT64_MAX,&e->bytes)||!integer(cur,UINT64_MAX,&n)||
           (!e->reason&&(n||e->recipe||e->status||e->bytes))||(e->reason&&!n)||
           !expiry_read(n,saved,wall,mono,DPI_TLS_LEARNED_MS,skew,&e->until_ms))return false;
        if(e->until_ms<=mono)*e=(struct dpi_evidence){0};
    }
    if(!c->winner.id&&!count&&!c->evidence.reason)return false;
    if(cur->i!=cur->n||(c->expires_ms<=mono&&c->learned_until_ms<=mono&&!c->evidence.reason))return false;
    if(c->expires_ms>mono&&!c->confirmed&&c->expires_ms-mono>DPI_PROVISIONAL_MS)return false;
    return true;
}
/* Файл читается целиком: размера нет предела, а усечённый файл (нет
 * перевода строки в конце) отвергается до применения хоть одной записи. */
int dpi_state_load(const char *path,struct dpi_picker *p,uint32_t epoch,uint64_t mono,uint64_t wall) {
    int fd=open(path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);if(fd<0)return errno==ENOENT?0:-1;
    struct stat st;if(fstat(fd,&st)||!S_ISREG(st.st_mode)||(st.st_mode&0022)){close(fd);errno=EINVAL;return -1;}
    size_t size=(size_t)st.st_size;char *data=malloc(size+1);if(!data){close(fd);errno=ENOMEM;return -1;}
    size_t have=0;
    while(have<size){ssize_t got=read(fd,data+have,size-have);
        if(got<0&&errno==EINTR)continue;
        if(got<=0)break;
        have+=(size_t)got;}
    int read_error=have<size&&errno!=0?errno:0;close(fd);
    if(read_error){free(data);errno=read_error;return -1;}
    size=have;data[size]=0;
    char *end_of_header=memchr(data,'\n',size);
    if(!end_of_header||data[size-1]!='\n'){free(data);errno=EINVAL;return -1;}
    *end_of_header=0;
    char *tokens[8];struct cursor head={tokens,0,0};char *save;
    for(char *w=strtok_r(data," ",&save);w&&head.n<8;w=strtok_r(NULL," ",&save))tokens[head.n++]=w;
    uint64_t saved;
    if(head.n!=2||strlen(tokens[0])!=4||memcmp(tokens[0],"DPI",3)||tokens[0][3]<'1'||tokens[0][3]>'9'||!integer(&(struct cursor){tokens+1,2,0},UINT64_MAX,&saved)){
        free(data);errno=EINVAL;return -1;}
    unsigned version=(unsigned)(tokens[0][3]-'0');struct layout layout=layout_for(version);bool skew=saved>wall;
    char **fields=NULL;size_t capacity=0;
    unsigned count=0;char *line=end_of_header+1;
    while(line<data+size){
        char *next=memchr(line,'\n',(size_t)(data+size-line));*next=0;
        size_t n=0;char *cursor_save;
        for(char *w=strtok_r(line," ",&cursor_save);w;w=strtok_r(NULL," ",&cursor_save)){
            if(n==capacity){size_t more=capacity?capacity*2:64;char **grown=realloc(fields,more*sizeof(*fields));
                if(!grown){free(fields);free(data);errno=ENOMEM;return -1;}fields=grown;capacity=more;}
            fields[n++]=w;}
        line=next+1;
        if(!n)continue;
        struct cursor cur={fields,n,0};
        bool family_line=layout.learned&&!strcmp(fields[0],"F");
        if(family_line){
            cur.i=1;struct dpi_family_prior family={0};
            if(family_read(&cur,&layout,epoch,saved,wall,mono,skew,&family))(void)dpi_pick_family_restore(p,&family);
            continue;
        }
        if(layout.groups&&!strcmp(fields[0],"P")){
            /* Строка предсказателя: сопоставима только на том же пути сети. */
            cur.i=1;struct dpi_predict_row row={0};uint64_t n,expiry;
            if(integer(&cur,UINT64_MAX,&expiry)&&expiry_read(expiry,saved,wall,mono,DPI_PREDICT_ROW_MS,skew,&row.expires_ms)&&row.expires_ms>mono&&
               integer(&cur,UINT32_MAX,&n)&&n==epoch&&(row.epoch=(uint32_t)n,true)&&
               integer(&cur,DPI_FEATURES-1,&n)&&(row.feature=(uint8_t)n,true)&&
               integer(&cur,UINT64_MAX,&row.key)&&integer(&cur,UINT64_MAX,&row.signature)&&
               integer(&cur,65535,&n)&&(row.ok=(uint16_t)n,true)&&integer(&cur,65535,&n)&&(row.tries=(uint16_t)n,true)&&
               recipe_read_any(&cur,&layout,&row.recipe)&&cur.i==cur.n)
                (void)dpi_pick_predict_restore(p,&row);
            continue;
        }
        if(layout.tagged){if(strcmp(fields[0],"E"))continue;cur.i=1;}
        struct dpi_cache_entry c={.used=true};
        if(!entry_read(&cur,&layout,epoch,saved,wall,mono,skew,&c))continue;
        const struct dpi_cache_entry *active=dpi_pick_cached(p,&c.target,mono);
        if(active&&c.expires_ms<=mono)continue;
        dpi_pick_restore(p,&c);++count;
    }
    free(fields);free(data);
    return (int)count;
}
