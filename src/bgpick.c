#define _GNU_SOURCE
#include "bgpick.h"
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <netdb.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <strings.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* Stable tie order per lane: later profiles lose ties, so the cheaper shape wins.
 * Profiles reuse the engine's own recipes (same IDs as dpi_compose and the Yv/zapret2
 * extensions), so a background winner is exactly what live learning would apply.
 * Order follows Zapret Manager's strategy test: fake+split and hostfake variants
 * (ZM v2/v7/v10, v3/v6/v9) first, then seqovl (v1/v4), then single shapes. */
#define M(...) {__VA_ARGS__}
#define R(nm,i,n,...) {nm,{.id=(i),.count=(n),.mods={__VA_ARGS__}}}
struct profile { const char *name; struct dpi_recipe recipe; };
static const struct profile
    direct={"direct",{0}},
    midsld=R("split-midsld",1,1,M(.kind=DPI_MOD_SPLIT,.repeats=1)),
    disorder=R("disorder-midsld",2,1,M(.kind=DPI_MOD_DISORDER,.repeats=1)),
    sniext=R("split-sniext",0x80000031u,1,M(.kind=DPI_MOD_SPLIT,.repeats=1,.position=DPI_POS_SNIEXT)),
    fake=R("fake-md5",3,1,M(.kind=DPI_MOD_FAKE_TLS,.repeats=1,.fooling=DPI_FOOL_MD5)),
    hostfake=R("hostfake-md5",4,1,M(.kind=DPI_MOD_HOSTFAKE,.repeats=1,.fooling=DPI_FOOL_MD5,.position=1)),
    fakesplit=R("fake-md5+split",5,2,M(.kind=DPI_MOD_FAKE_TLS,.repeats=1,.fooling=DPI_FOOL_MD5),M(.kind=DPI_MOD_SPLIT,.repeats=1)),
    fake2split=R("fake-md5x2+split",6,2,M(.kind=DPI_MOD_FAKE_TLS,.repeats=2,.fooling=DPI_FOOL_MD5),M(.kind=DPI_MOD_SPLIT,.repeats=1)),
    seqovl=R("seqovl-681",7,1,M(.kind=DPI_MOD_SPLIT,.repeats=1,.overlap=681,.position=2)),
    multidis=R("disorder-ovl1",8,1,M(.kind=DPI_MOD_DISORDER,.repeats=1,.overlap=1)),
    fakehost=R("fake-md5+hostfake",9,2,M(.kind=DPI_MOD_FAKE_TLS,.repeats=1,.fooling=DPI_FOOL_MD5),M(.kind=DPI_MOD_HOSTFAKE,.repeats=1,.fooling=DPI_FOOL_MD5,.position=1)),
    fakehostts=R("fake-ts+hostfake",10,2,M(.kind=DPI_MOD_FAKE_TLS,.repeats=1,.fooling=DPI_FOOL_TS),M(.kind=DPI_MOD_HOSTFAKE,.repeats=1,.fooling=DPI_FOOL_MD5,.position=1)),
    yv08=R("yv08-hostfake-ts",DPI_YV08,1,M(.kind=DPI_MOD_HOSTFAKE,.repeats=1,.fooling=DPI_FOOL_TS,.position=DPI_HOST_GOOGLE_TS)),
    yvsni=R("yv-sniext-ovl1",DPI_YV_SNIEXT_OV1,1,M(.kind=DPI_MOD_SPLIT,.repeats=1,.position=DPI_POS_SNIEXT_OV1,.overlap=1)),
    yv681=R("yv-google-681",DPI_YV_GOOGLE_681,1,M(.kind=DPI_MOD_SPLIT,.repeats=1,.position=DPI_POS_GOOGLE_1,.overlap=681)),
    endhost=R("yv-endhost",DPI_YV_ENDHOST,1,M(.kind=DPI_MOD_DISORDER,.repeats=1,.position=DPI_POS_ENDHOST)),
    qfake=R("quic-fake",101,1,M(.kind=DPI_MOD_FAKE_QUIC,.repeats=1)),
    qsplit=R("quic-split",102,1,M(.kind=DPI_MOD_QUIC_SPLIT,.repeats=1)),
    qdisorder=R("quic-disorder",103,1,M(.kind=DPI_MOD_QUIC_DISORDER,.repeats=1)),
    qfakedis=R("quic-fake+disorder",104,2,M(.kind=DPI_MOD_FAKE_QUIC,.repeats=1),M(.kind=DPI_MOD_QUIC_DISORDER,.repeats=1)),
    qfake2dis=R("quic-fakex2+disorder",105,2,M(.kind=DPI_MOD_FAKE_QUIC,.repeats=2),M(.kind=DPI_MOD_QUIC_DISORDER,.repeats=1)),
    qfake2=R("quic-fakex2",106,1,M(.kind=DPI_MOD_FAKE_QUIC,.repeats=2)),
    q620=R("yv-quic-default620",DPI_YV_DEFAULT620,1,M(.kind=DPI_MOD_FAKE_QUIC,.repeats=2,.position=DPI_UDP_RAW_DEFAULT620));
#undef R
#undef M
#define TCP_GENERAL {&direct,&fakesplit,&fakehost,&fakehostts,&fake2split,&seqovl,&multidis,&hostfake,&fake,&midsld,&disorder,&sniext}
static const struct profile *const catalog[BG_LANES][BG_PROFILES+1]={
    [BG_TCP_SITES]=TCP_GENERAL,
    [BG_TCP_YOUTUBE]={&direct,&yv08,&yvsni,&yv681,&endhost,&fakesplit,&fakehost,&fakehostts,&fake2split,&seqovl,&multidis,&midsld,&disorder},
    [BG_TCP_CDN]=TCP_GENERAL,
    [BG_QUIC_SITES]={&direct,&qfake,&qfake2,&qfakedis,&qfake2dis,&qsplit,&qdisorder},
    [BG_QUIC_YOUTUBE]={&direct,&q620,&qfake,&qfake2,&qfakedis,&qfake2dis,&qsplit,&qdisorder}
};
#undef TCP_GENERAL
static const unsigned lane_group[BG_LANES]={
    [BG_TCP_SITES]=BG_SITES,[BG_TCP_YOUTUBE]=BG_YOUTUBE,[BG_TCP_CDN]=BG_CDN,
    [BG_QUIC_SITES]=BG_SITES,[BG_QUIC_YOUTUBE]=BG_YOUTUBE
};
static const char *const group_names[BG_GROUPS]={"sites","youtube","cdn"};
static const char *const lane_names[BG_LANES]={"sites","youtube","cdn","quic-sites","quic-youtube"};
static const char *const defaults[BG_GROUPS][BG_HOSTS]={
    [BG_SITES]={"discord.com","rutracker.org","www.gosuslugi.ru","instagram.com","facebook.com","ntc.party","nalog.ru","lkfl2.nalog.ru","rutube.ru","nnmclub.to","rutor.info","openwrt.org","x.com","forum.ru-board.com","play.google.com","downloads.openwrt.org","raw.githubusercontent.com","esia.gosuslugi.ru"},
    [BG_YOUTUBE]={
        "youtu.be","youtube.com","i.ytimg.com",
        "i9.ytimg.com","yt3.ggpht.com","yt4.ggpht.com",
        "googleapis.com","jnn-pa.googleapis.com","googleusercontent.com",
        "signaler-pa.youtube.com","youtubei.googleapis.com","manifest.googlevideo.com",
        "yt3.googleusercontent.com","rr4---sn-q4flrnsl.googlevideo.com","rr5---sn-n8v7knez.googlevideo.com",
        "rr2---sn-q4fl6ndl.googlevideo.com","rr1---sn-q4fl6n6y.googlevideo.com","rr1---sn-4axm-n8vs.googlevideo.com",
        "rr2---sn-hgn7ynek.googlevideo.com","rr14---sn-n8v7kn7r.googlevideo.com","rr16---sn-axq7sn76.googlevideo.com",
        "rr4---sn-jvhnu5g-c35d.googlevideo.com","rr1---sn-8ph2xajvh-5xge.googlevideo.com","rr1---sn-xguxaxjvh-gufl.googlevideo.com",
        "rr1---sn-gvnuxaxjvh-5gie.googlevideo.com","rr1---sn-gvnuxaxjvh-o8ge.googlevideo.com","rr5---sn-gvnuxaxjvh-n8vk.googlevideo.com",
        "rr10---sn-gvnuxaxjvh-304z.googlevideo.com","rr12---sn-gvnuxaxjvh-bvwz.googlevideo.com","rr1---sn-ug5onuxaxjvh-p3ul.googlevideo.com",
        "rr1---sn-ug5onuxaxjvh-n8v6.googlevideo.com","rr1---sn-u5uuxaxjvhg0-ocje.googlevideo.com",
    },
    [BG_CDN]={
#include "bg_cdn_hosts.h"
    }
};
static bool suffix(const char *host,const char *root){
    size_t n=strlen(host),r=strlen(root);if(n&&host[n-1]=='.')--n;
    return n>=r&&(n==r||host[n-r-1]=='.')&&!strncasecmp(host+n-r,root,r);
}
static bool cdn(const struct bgpick *b,const char *s){
    size_t n=strlen(s);if(n&&s[n-1]=='.')--n;
    for(unsigned i=0;i<b->group[BG_CDN].count;++i){
        const char *entry=b->group[BG_CDN].hosts[i];
        if(strlen(entry)==n&&!strncasecmp(s,entry,n))return true;
    }
    return false;
}
static bool yv(const struct bgpick *b,const char *s){
    static const char *const roots[]={"googlevideo.com","ytimg.com","youtube.com","youtu.be","youtube-nocookie.com","ggpht.com","yt3.googleusercontent.com","youtubei.googleapis.com","jnn-pa.googleapis.com"};
    for(unsigned i=0;i<sizeof(roots)/sizeof(*roots);++i)if(suffix(s,roots[i]))return true;
    for(unsigned i=0;i<b->group[BG_YOUTUBE].count;++i){
        const char *entry=b->group[BG_YOUTUBE].hosts[i];
        /* An apex in ZM's test URLs need not own every Google API / user subdomain. */
        if(!b->group[BG_YOUTUBE].custom&&(!strcmp(entry,"googleapis.com")||!strcmp(entry,"googleusercontent.com"))){
            if(!strcasecmp(s,entry))return true;
        }else if(suffix(s,entry))return true;
    }
    return false;
}
static bool valid_host(const char *s){
    size_t len=strlen(s);if(!len||len>253||!strchr(s,'.'))return false;
    unsigned label=0;bool alpha=false;
    for(size_t i=0;i<=len;++i){char c=s[i];
        if(!c||c=='.'){if(!label||s[i-1]=='-')return false;label=0;continue;}
        if(c>='a'&&c<='z')alpha=true;
        else if(!(c>='0'&&c<='9')&&(c!='-'||!label))return false;
        if(++label>63)return false;
    }
    return alpha;
}
int bg_init(struct bgpick *b,const struct dpi_probes *contexts,const char *file,unsigned hours){
    memset(b,0,sizeof(*b));b->pipe=-1;b->hours=hours;b->probes.sample=true;
    if(contexts){b->probes.tls=contexts->tls;b->probes.quic=contexts->quic;}
    for(unsigned i=0;i<DPI_MAX_LEGS;++i)b->probes.legs[i].fd=-1;
    for(unsigned g=0;g<BG_GROUPS;++g)for(unsigned i=0;i<BG_HOSTS&&defaults[g][i];++i){strcpy(b->group[g].hosts[i],defaults[g][i]);++b->group[g].count;}
    if(!file)return 0;
    int fd=open(file,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);if(fd<0)return -1;
    struct stat st;if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_size>32768){close(fd);errno=EINVAL;return -1;}
    FILE *f=fdopen(fd,"r");if(!f){close(fd);return -1;}
    bool seen[BG_GROUPS]={0};char line[320];unsigned lines=0;
    while(fgets(line,sizeof(line),f)){
        char group[12],host[254],extra;
        if(++lines>256||(!strchr(line,'\n')&&!feof(f)))goto bad;
        if(sscanf(line," %c",&extra)!=1||extra=='#')continue;
        if(sscanf(line,"%11s %253s %c",group,host,&extra)!=2||!valid_host(host))goto bad;
        unsigned g=0;while(g<BG_GROUPS&&strcmp(group,group_names[g]))++g;if(g==BG_GROUPS)goto bad;
        struct bg_group *v=&b->group[g];if(!seen[g]){v->count=0;v->custom=seen[g]=true;}
        for(unsigned j=0;j<v->count;++j)if(!strcmp(v->hosts[j],host))goto bad;
        if(v->count==BG_HOSTS)goto bad;
        strcpy(v->hosts[v->count++],host);
    }
    if(ferror(f))goto bad;
    return fclose(f);
bad: fclose(f);errno=EINVAL;return -1;
}
struct addr {uint8_t family,bytes[16];};
typedef struct addr resolved_hosts[BG_GROUPS][BG_HOSTS];
_Static_assert(sizeof(resolved_hosts)<=4096,"resolver reply must fit in Linux PIPE_BUF");
_Static_assert(BG_HOSTS<=64,"host masks must cover the entire group");

/* Same address pools as steer (src/model/spec.h). Also reject mapped fake IPv4 and zero. */
static bool unusable_ip(unsigned family,const uint8_t *ip){
    static const uint8_t fake6[12]={0xfd,0xfe,0xdc,0xba,0x98,0x76};
    static const uint8_t mapped[12]={0,0,0,0,0,0,0,0,0,0,0xff,0xff};
    static const uint8_t zero[16];
    if(family==6){
        if(!memcmp(ip,fake6,sizeof(fake6)))return true;
        if(memcmp(ip,mapped,sizeof(mapped)))return !memcmp(ip,zero,16);
        ip+=12;
    }
    return !memcmp(ip,zero,4)||(ip[0]==198&&(ip[1]&0xfe)==18);
}
static void resolve_system(const struct bgpick *b,resolved_hosts a){
    for(unsigned g=0;g<BG_GROUPS;++g)for(unsigned i=0;i<b->group[g].count;++i){
        struct addrinfo hints={.ai_socktype=SOCK_STREAM},*result;char fqdn[256];
        snprintf(fqdn,sizeof(fqdn),"%s.",b->group[g].hosts[i]);
        if(getaddrinfo(fqdn,NULL,&hints,&result))continue;
        for(struct addrinfo *r=result;r;r=r->ai_next){
            const void *ip;unsigned family;
            if(r->ai_family==AF_INET){family=4;ip=&((struct sockaddr_in*)r->ai_addr)->sin_addr;}
            else if(r->ai_family==AF_INET6){family=6;ip=&((struct sockaddr_in6*)r->ai_addr)->sin6_addr;}
            else continue;
            if(unusable_ip(family,ip))continue;
            a[g][i].family=family;memcpy(a[g][i].bytes,ip,family==4?4:16);break;
        }
        freeaddrinfo(result);
    }
}
static void resolve_steer(const struct bgpick *b,resolved_hosts a){
    const char *argv[BG_GROUPS*BG_HOSTS+9]={b->resolve_bin,"resolve","--timeout","60000"};
    unsigned n=4;
    if(b->resolve_spec&&*b->resolve_spec){argv[n++]="--spec";argv[n++]=b->resolve_spec;}
    if(b->resolve_state&&*b->resolve_state){argv[n++]="--state-dir";argv[n++]=b->resolve_state;}
    for(unsigned g=0;g<BG_GROUPS;++g)for(unsigned i=0;i<b->group[g].count;++i)argv[n++]=b->group[g].hosts[i];
    int fd[2];if(pipe2(fd,O_CLOEXEC))return;
    pid_t parent=getpid(),pid=fork();
    if(!pid){
        /* Path reset / alarm kills the resolver; do not leave its DNS client behind. */
        if(prctl(PR_SET_PDEATHSIG,SIGKILL)||getppid()!=parent)_exit(1);
        close(3); /* only the resolver may write the fixed binary reply */
        close(fd[0]);
        if(dup2(fd[1],STDOUT_FILENO)<0)_exit(1);
        if(fd[1]!=STDOUT_FILENO)close(fd[1]);
        execv(b->resolve_bin,(char *const *)argv);
        _exit(127);
    }
    close(fd[1]);if(pid<0){close(fd[0]);return;}
    FILE *f=fdopen(fd[0],"r");
    if(f){
        char line[254+INET6_ADDRSTRLEN+2];
        while(fgets(line,sizeof(line),f)){
            char *end=strchr(line,'\n'),*ip=strchr(line,'\t');
            if(!end)break;
            if(!ip)continue;
            *end=0;*ip++=0;
            struct addr r={0};
            if(inet_pton(AF_INET,ip,r.bytes)==1)r.family=4;
            else if(inet_pton(AF_INET6,ip,r.bytes)==1)r.family=6;
            else continue;
            if(unusable_ip(r.family,r.bytes))continue;
            for(unsigned g=0;g<BG_GROUPS;++g)for(unsigned i=0;i<b->group[g].count;++i)
                if(!strcmp(b->group[g].hosts[i],line)&&(!a[g][i].family||(r.family==4&&a[g][i].family==6)))
                    a[g][i]=r;
        }
        fclose(f);
    }else close(fd[0]);
    int status;pid_t done;
    do {done=waitpid(pid,&status,0);} while(done<0&&errno==EINTR);
    /* Exit 1 may still return valid addresses for some names. Never retry through libc. */
    if(done!=pid||!WIFEXITED(status)||WEXITSTATUS(status)>1)memset(a,0,sizeof(resolved_hosts));
}

/* One bounded pipe write (< PIPE_BUF); no DNS, disk I/O or wait for DNS on the NFQUEUE thread. */
static int resolve_start(struct bgpick *b,uint32_t epoch){
    for(unsigned g=0;g<BG_GROUPS;++g)for(unsigned i=0;i<b->group[g].count;++i){
        struct dpi_target *t=&b->targets[g][i];*t=(struct dpi_target){.proto=6,.port=443,.path_epoch=epoch};
        strcpy(t->host,b->group[g].hosts[i]);}
    int fd[2];if(pipe2(fd,O_CLOEXEC|O_NONBLOCK))return -1;
    pid_t parent=getpid(),pid=fork();if(pid<0){close(fd[0]);close(fd[1]);return -1;}
    if(!pid){
        if(prctl(PR_SET_PDEATHSIG,SIGKILL)||getppid()!=parent)_exit(1);
        if(dup2(fd[1],3)<0)_exit(1);
#ifdef SYS_close_range
        if(syscall(SYS_close_range,4u,~0u,0u)<0)
#endif
        {long max=sysconf(_SC_OPEN_MAX);for(int i=4;i<max;++i)close(i);}
        signal(SIGALRM,SIG_DFL);alarm(BG_DNS_SECONDS);(void)setpriority(PRIO_PROCESS,0,15);
        resolved_hosts a={0};
        if(b->resolve_bin&&*b->resolve_bin)resolve_steer(b,a);
        else resolve_system(b,a);
        _exit(write(3,a,sizeof(a))==(ssize_t)sizeof(a)?0:1);
    }
    close(fd[1]);b->pipe=fd[0];b->resolver=pid;b->resolving=true;return 0;
}
static void finish(struct bgpick *b){
    if(b->resolving){close(b->pipe);b->pipe=-1;if(b->resolver>0)kill(b->resolver,SIGKILL);}
    if(b->running)dpi_probe_cancel(&b->probes,0);
    b->resolving=b->running=false;
}
static void end_round(struct bgpick *b,uint64_t now){
    finish(b);
    b->earliest=now+BG_COOLDOWN;
    if(b->due<b->earliest)b->due=b->earliest;
}
void bg_reset(struct bgpick *b,uint64_t now){
    finish(b);b->due=now>b->earliest?now:b->earliest;
    memset(b->lanes,0,sizeof(b->lanes));
}
void bg_close(struct bgpick *b){finish(b);if(b->resolver>0)while(waitpid(b->resolver,NULL,0)<0&&errno==EINTR){}b->resolver=0;}
static void advance(struct bgpick *b,bool ok,uint64_t now){
    unsigned g=lane_group[b->lane],n=b->group[g].count;
    struct bg_result *best=&b->pending[b->lane];
    const uint64_t bit=UINT64_C(1)<<b->h;
    bool resolved=b->targets[g][b->h].family!=0;
    if(!b->profile){
        if(!resolved)++best->unresolved;
        else if(ok)++best->direct;
        else b->candidates|=bit;
    }else if(ok){
        b->covered|=bit;
        ++b->score;
    }
    if(resolved)b->pace=now+BG_PACE_MS;
    do { ++b->h; } while(b->profile&&b->h<n&&!(b->candidates&(UINT64_C(1)<<b->h)));
    if(b->h<n)return;
    if(b->score>best->ok){best->profile=b->profile;best->ok=b->score;}
    b->score=b->h=0;
    ++b->profile;
    /* A profile losing on score may still contribute a new host to the union.
     * Only a winner covering every candidate proves no more evidence is needed. */
    if(catalog[b->lane][b->profile]&&best->ok<(unsigned)__builtin_popcountll(b->candidates)){
        while(!(b->candidates&(UINT64_C(1)<<b->h)))++b->h;
        return;
    }
    best->hosts=n-best->unresolved;
    best->total=(unsigned)__builtin_popcountll(b->covered);
    best->dead=best->hosts-best->direct-best->total;
    /* A strong baseline with no demonstrated benefit; one dead endpoint
     * is tolerable only when at least 90% of the tested hosts worked directly. */
    best->no_bypass=best->hosts&&!best->total&&best->dead<=1&&10*best->direct>=9*best->hosts;
    b->candidates=b->covered=0;
    b->profile=0;
    unsigned lanes=b->probes.quic?BG_LANES:BG_GROUPS;
    if(++b->lane<lanes)return;
    uint64_t at=(uint64_t)time(NULL);
    for(unsigned i=0;i<lanes;++i){b->pending[i].at=at;b->lanes[i].result=b->pending[i];b->lanes[i].observations=0;}
    end_round(b,now);
}
static void sample_result(void *ctx,const struct dpi_leg *leg,const struct dpi_probe_result *r,bool final,uint64_t now){
    struct bgpick *b=ctx;
    if(final)advance(b,r->certificate_ok&&r->exchange_ok&&r->status>=200&&r->status<=599&&
        r->status!=451&&(!leg->recipe.count||r->modification_applied)&&
        (b->lane!=BG_TCP_CDN||r->body_complete||r->unique_bytes>=BG_CDN_BYTES),now);
}
void bg_tick(struct bgpick *b,uint64_t now,uint32_t epoch,const char *iface,uint32_t mark,bool busy,short events){
    if(b->resolver>0&&waitpid(b->resolver,NULL,WNOHANG)==b->resolver)b->resolver=0;
    if(!b->hours)return;
    if(b->epoch!=epoch){if(b->running||b->lanes[0].result.at)bg_reset(b,now);b->epoch=epoch;}
    if(!b->running){
        if(busy||now<b->due||b->resolver>0)return;
        b->earliest=now+BG_COOLDOWN;b->due=now+(uint64_t)b->hours*3600000;
        if(resolve_start(b,epoch))return;
        b->running=true;b->end=now+BG_ROUND_MS;b->pace=now;b->attempts=b->packets=b->lane=b->h=b->profile=b->score=0;
        b->candidates=b->covered=0;
        memset(b->pending,0,sizeof(b->pending));return;
    }
    if(now>=b->end||b->packets>=BG_PACKET_LIMIT){end_round(b,now);return;}
    if(b->resolving){resolved_hosts a;ssize_t n=read(b->pipe,a,sizeof(a));
        if(n<0&&(errno==EAGAIN||errno==EINTR))return;
        if(n!=sizeof(a))memset(a,0,sizeof(a)); /* Child failed or hit its alarm: no DNS evidence. */
        close(b->pipe);b->pipe=-1;b->resolving=false;
        for(unsigned g=0;g<BG_GROUPS;++g)for(unsigned i=0;i<b->group[g].count;++i){b->targets[g][i].family=a[g][i].family;memcpy(b->targets[g][i].address,a[g][i].bytes,16);}
    }
    struct dpi_probe *p=&b->probes.legs[0];
    if(busy){if(p->stage!=DPI_PROBE_UNUSED){dpi_probe_cancel(&b->probes,0);b->pace=now+BG_PACE_MS;}return;}
    if(p->stage!=DPI_PROBE_UNUSED){dpi_probe_step(&b->probes,0,events,now,sample_result,b);return;}
    if(now<b->pace)return;
    if(!b->targets[lane_group[b->lane]][b->h].family){advance(b,false,now);return;}
    if(b->attempts>=BG_ATTEMPT_LIMIT){end_round(b,now);return;}
    ++b->attempts;b->leg_packets=0;
    b->probes.sample_body_limit=b->lane==BG_TCP_CDN?BG_CDN_BYTES:0;
    struct dpi_leg leg={.target=b->targets[lane_group[b->lane]][b->h],.recipe=catalog[b->lane][b->profile]->recipe,.deadline_ms=now+BG_PROBE_MS};
    if(b->lane>=BG_GROUPS){leg.target.proto=17;leg.target.variant=1;}
    if(!dpi_recipe_target_allowed(&leg.recipe,&leg.target)||dpi_probe_start(&b->probes,&leg,iface,mark)<0)advance(b,false,now);
    else ++b->started;
}
const struct dpi_recipe *bg_default(const struct bgpick *b,const struct dpi_target *t,unsigned *group){
    bool quic=t->proto==17&&t->variant==1;
    if(!b->hours||t->path_epoch!=b->epoch||(!quic&&t->proto!=6)||t->port!=443||!t->host[0])return NULL;
    *group=!quic&&cdn(b,t->host)?BG_TCP_CDN:
        quic?(yv(b,t->host)?BG_QUIC_YOUTUBE:BG_QUIC_SITES):(yv(b,t->host)?BG_TCP_YOUTUBE:BG_TCP_SITES);
    const struct bg_result *r=&b->lanes[*group].result;
    const struct dpi_recipe *recipe=&catalog[*group][r->profile]->recipe;
    return (r->ok||r->no_bypass)&&dpi_recipe_target_allowed(recipe,t)?recipe:NULL;
}
void bg_health(struct bgpick *b,unsigned g,uint64_t host,bool ok,uint64_t now){
    struct bg_lane *v=&b->lanes[g];if((!v->result.ok&&!v->result.no_bypass)||b->running)return;
    unsigned n=v->observations<8?v->observations:8,i=0;
    for(;i<n;++i)if(v->health[i].host==host)break;
    if(i==n)i=(v->observations++)%8;
    v->health[i].host=host;v->health[i].ok=ok;
    if(v->observations<4)return;
    n=v->observations<8?v->observations:8;unsigned successes=0;
    for(i=0;i<n;++i)successes+=v->health[i].ok;
    unsigned tested=v->result.no_bypass?v->result.hosts:v->result.total;
    unsigned passed=v->result.no_bypass?v->result.direct:v->result.ok;
    /* At least 25 percentage points below the last measured fraction. */
    if(4*successes*tested+n*tested<=4*n*passed){uint64_t next=now>b->earliest?now:b->earliest;if(next<b->due)b->due=next;}
}
static void result_json(const struct bgpick *b,unsigned lane,char *dst,size_t cap){
    const struct bg_result *r=&b->lanes[lane].result;
    char name[40]="null";
    if(r->ok||r->no_bypass)snprintf(name,sizeof(name),"\"%s\"",catalog[lane][r->profile]->name);
    snprintf(dst,cap,"{\"name\":%s,\"ok\":%u,\"total\":%u,\"direct\":%u,\"dead\":%u,\"hosts\":%u,\"unresolved\":%u,\"at\":%" PRIu64
        ",\"no_bypass\":%s%s}",name,r->ok,r->total,r->direct,r->dead,r->hosts,r->unresolved,r->at,r->no_bypass?"true":"false",
        lane!=BG_TCP_CDN?"":r->at?",\"freeze_checked\":true":",\"freeze_checked\":false");
}
int bg_json(const struct bgpick *b,char *dst,size_t cap){
    const char *phase=!b->hours?"disabled":!b->running?"idle":b->resolving?"dns":
        lane_names[b->lane];
    char r[BG_LANES][208],q[448]="null";
    for(unsigned i=0;i<BG_LANES;++i)result_json(b,i,r[i],sizeof(r[i]));
    if(b->probes.quic)snprintf(q,sizeof(q),"{\"sites\":%s,\"youtube\":%s}",r[BG_QUIC_SITES],r[BG_QUIC_YOUTUBE]);
    return snprintf(dst,cap,"{\"sites\":%s,\"youtube\":%s,\"cdn\":%s,\"quic\":%s,\"running\":%s,\"phase\":\"%s\"}",
        r[BG_TCP_SITES],r[BG_TCP_YOUTUBE],r[BG_TCP_CDN],q,b->running?"true":"false",phase);
}
