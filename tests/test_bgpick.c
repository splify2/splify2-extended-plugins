/* Exercise production scoring/scheduling without DNS, root or external sites. */
#define _GNU_SOURCE
#include "../src/bgpick.h"
#include <assert.h>
#include <netdb.h>
#include <poll.h>
#include <stdlib.h>
static int fake_start(struct dpi_probes *,const struct dpi_leg *,const char *,uint32_t);
static void fake_step(struct dpi_probes *,unsigned,short,uint64_t,dpi_probe_fn,void *);
static int fake_getaddrinfo(const char *,const char *,const struct addrinfo *,struct addrinfo **);
static void fake_freeaddrinfo(struct addrinfo *);
#define dpi_probe_start fake_start
#define dpi_probe_step fake_step
#define getaddrinfo fake_getaddrinfo
#define freeaddrinfo fake_freeaddrinfo
#include "../src/bgpick.c"
#undef dpi_probe_start
#undef dpi_probe_step
#undef getaddrinfo
#undef freeaddrinfo

static int fake_getaddrinfo(const char *host,const char *service,const struct addrinfo *hints,struct addrinfo **out){
    static struct sockaddr_in ip4[2];
    static struct sockaddr_in6 ip6;
    static struct addrinfo rr[3];
    assert(!service&&hints->ai_socktype==SOCK_STREAM);
    if(strcmp(host,"good.test.")&&strcmp(host,"fake.test."))return EAI_NONAME;
    assert(inet_pton(AF_INET,"198.19.1.2",&ip4[0].sin_addr)==1);
    assert(inet_pton(AF_INET6,"fdfe:dcba:9876::1",&ip6.sin6_addr)==1);
    assert(inet_pton(AF_INET,"192.0.2.7",&ip4[1].sin_addr)==1);
    rr[0]=(struct addrinfo){.ai_family=AF_INET,.ai_addr=(struct sockaddr *)&ip4[0],.ai_next=&rr[1]};
    rr[1]=(struct addrinfo){.ai_family=AF_INET6,.ai_addr=(struct sockaddr *)&ip6,
        .ai_next=!strcmp(host,"good.test.")?&rr[2]:NULL};
    rr[2]=(struct addrinfo){.ai_family=AF_INET,.ai_addr=(struct sockaddr *)&ip4[1]};
    *out=rr;
    return 0;
}
static void fake_freeaddrinfo(struct addrinfo *r){assert(r);}

static void resolver(void){
    static struct bgpick b;
    assert(!bg_init(&b,NULL,NULL,6));
    b.group[BG_SITES].count=3;
    strcpy(b.group[BG_SITES].hosts[0],"good.test");
    strcpy(b.group[BG_SITES].hosts[1],"fake.test");
    strcpy(b.group[BG_SITES].hosts[2],"v6.test");
    b.group[BG_YOUTUBE].count=1;
    strcpy(b.group[BG_YOUTUBE].hosts[0],"good.test");
    b.group[BG_CDN].count=1;
    strcpy(b.group[BG_CDN].hosts[0],"fake.test");

    char script[]="/tmp/bgpick-resolve-XXXXXX";
    int fd=mkstemp(script);assert(fd>=0);
    const char stub[]="#!/bin/sh\n"
        "[ \"$*\" = 'resolve --timeout 60000 --spec /tmp/spec.test --state-dir /tmp/state.test good.test fake.test v6.test good.test fake.test' ] || exit 2\n"
        "printf 'good.test\\t198.18.1.2\\ngood.test\\t2001:db8::7\\ngood.test\\t192.0.2.8\\n"
        "fake.test\\tfdfe:dcba:9876::1\\nfake.test\\t::ffff:198.19.0.1\\n"
        "v6.test\\t2001:db8::8\\n'\nexit 1\n";
    assert(write(fd,stub,sizeof(stub)-1)==(ssize_t)sizeof(stub)-1&&!fchmod(fd,0700));close(fd);
    b.resolve_spec="/tmp/spec.test";b.resolve_state="/tmp/state.test";
    const char *bins[]={NULL,script,"/nonexistent/steer"};
    for(unsigned i=0;i<3;++i){
        b.resolve_bin=bins[i];assert(!resolve_start(&b,17));
        struct pollfd p={.fd=b.pipe,.events=POLLIN};
        assert(poll(&p,1,5000)==1&&(p.revents&POLLIN));
        resolved_hosts a;assert(read(b.pipe,a,sizeof(a))==sizeof(a));
        assert(a[BG_SITES][0].family==(i==2?0:4));
        if(i<2)assert(a[BG_SITES][0].bytes[3]==7+i&&a[BG_YOUTUBE][0].family==4);
        assert(!a[BG_SITES][1].family&&!a[BG_CDN][0].family);
        assert(a[BG_SITES][2].family==(i==1?6:0));
        bg_close(&b);
    }
    unlink(script);
}

static void configure(struct bgpick *b,const char *text,bool valid){
    char path[]="/tmp/bgpick-config-XXXXXX";int fd=mkstemp(path);assert(fd>=0);
    assert(write(fd,text,strlen(text))==(ssize_t)strlen(text));close(fd);
    assert((bg_init(b,NULL,path,6)==0)==valid);unlink(path);
}
static void arm(struct bgpick *b){
    b->running=true;b->lane=b->h=b->profile=b->score=b->attempts=b->packets=0;
    b->candidates=b->covered=0;memset(b->pending,0,sizeof(b->pending));
    for(unsigned g=0;g<BG_GROUPS;++g)for(unsigned h=0;h<b->group[g].count;++h){
        struct dpi_target *t=&b->targets[g][h];*t=(struct dpi_target){.proto=6,.family=4,.port=443,.path_epoch=b->epoch};
        strcpy(t->host,b->group[g].hosts[h]);
    }
}
static struct dpi_probe_result reply(void){
    return (struct dpi_probe_result){.status=200,.exchange_ok=true,.certificate_ok=true,.modification_applied=true,.body_complete=true};
}
static void test_reply(struct bgpick *b,struct dpi_probe_result r){
    struct dpi_leg leg={.recipe=catalog[b->lane][b->profile]->recipe};
    unsigned lane=b->lane,host=b->h,profile=b->profile;
    sample_result(b,&leg,&r,false,500);assert(lane==b->lane&&host==b->h&&profile==b->profile);
    sample_result(b,&leg,&r,true,501);
}
static void scoring(void){
    static struct bgpick b;
    assert(!bg_init(&b,NULL,NULL,6));b.probes.quic=SSL_CTX_new(TLS_client_method());assert(b.probes.quic);
    arm(&b);unsigned visits[BG_LANES][BG_PROFILES+1][BG_HOSTS]={0};
    while(b.running){
        unsigned lane=b.lane,h=b.h,p=b.profile;
        assert(!visits[lane][p][h]++&&!b.lanes[BG_TCP_SITES].result.at);
        struct dpi_probe_result r=reply();
        if(lane==BG_TCP_SITES){
            /* 14 controls; recipe 1 opens two, a late losing recipe adds a
             * third; one remains dead, even though its unmodified GET works. */
            if(!p)r.status=h<=3?451:200;
            else {assert(h<=3);r.exchange_ok=(p==1&&h<=1)||(p==11&&h==2)||h==3;r.modification_applied=h!=3;}
        }else if(lane==BG_TCP_CDN){
            if(h==0&&!p){r.unique_bytes=18*1024;r.body_complete=false;r.exchange_ok=false;r.failure=DPI_PROBE_FAILURE_TIMEOUT;}
            if(h==0&&p){r.unique_bytes=BG_CDN_BYTES;r.body_complete=false;} /* threshold, no EOF */
            /* Every other CDN host has a valid short complete response. */
        }else if(lane==BG_QUIC_SITES){
            if(!p)r.exchange_ok=false;
        }else assert(!p); /* Every YouTube host worked directly. */
        test_reply(&b,r);
    }
    const struct bg_result *r=&b.lanes[BG_TCP_SITES].result;
    assert(r->at&&r->profile==1&&r->ok==2&&r->total==3&&r->direct==14&&r->dead==1&&r->hosts==18&&!r->no_bypass);
    r=&b.lanes[BG_TCP_CDN].result;
    assert(r->profile==1&&r->ok==1&&r->total==1&&r->direct==35&&!r->dead&&r->hosts==36&&!r->no_bypass);
    r=&b.lanes[BG_TCP_YOUTUBE].result;
    assert(r->direct==32&&r->hosts==32&&!r->total&&!r->ok&&!r->dead&&r->no_bypass);
    assert(b.lanes[BG_QUIC_SITES].result.ok==18&&b.lanes[BG_QUIC_YOUTUBE].result.direct==32);
    for(unsigned lane=0;lane<BG_LANES;++lane)
        for(unsigned h=0;h<b.group[lane_group[lane]].count;++h)assert(visits[lane][0][h]==1);
    assert(!visits[BG_TCP_CDN][2][0]&&!visits[BG_QUIC_SITES][2][0]); /* perfect winner */
    char json[BG_JSON_CAP];assert(bg_json(&b,json,sizeof(json))<(int)sizeof(json));
    assert(strstr(json,"\"cdn\":{\"name\":\"fake-md5+split\",\"ok\":1,\"total\":1,\"direct\":35,\"dead\":0,\"hosts\":36"));
    assert(strstr(json,"\"freeze_checked\":true")&&strstr(json,"\"quic\":{\"sites\":"));
    struct dpi_target t={.host="HYPERION-CS.GITHUB.IO.",.port=443,.proto=6};unsigned lane;
    assert(bg_default(&b,&t,&lane)->id==5&&lane==BG_TCP_CDN);
    t.proto=17;t.variant=1;assert(bg_default(&b,&t,&lane)->id==101&&lane==BG_QUIC_SITES);
    t.variant=2;assert(!bg_default(&b,&t,&lane));t.proto=6;
    strcpy(t.host,"x.hyperion-cs.github.io");assert(bg_default(&b,&t,&lane)->id==5&&lane==BG_TCP_SITES);
    strcpy(t.host,"r1.GOOGLEVIDEO.com.");assert(!bg_default(&b,&t,&lane)->count&&lane==BG_TCP_YOUTUBE);
    strcpy(t.host,"youtube.com.example");assert(bg_default(&b,&t,&lane)->id==5&&lane==BG_TCP_SITES);
    t.port=8443;assert(!bg_default(&b,&t,&lane));t.port=443;t.path_epoch=9;assert(!bg_default(&b,&t,&lane));
    b.due=21600000;b.earliest=900000;
    for(int i=0;i<20;++i)bg_health(&b,BG_TCP_YOUTUBE,1,false,1000);
    assert(b.lanes[BG_TCP_YOUTUBE].observations==1&&b.due==21600000);
    for(int i=2;i<=4;++i)bg_health(&b,BG_TCP_YOUTUBE,(uint64_t)i,true,1000);
    assert(b.due==900000);
    bg_tick(&b,2000,1,NULL,0,true,0);assert(!b.running&&!b.lanes[BG_TCP_SITES].result.at);
    bg_close(&b);SSL_CTX_free(b.probes.quic);
}
static void threshold(void){
    static struct bgpick b;
    const struct {unsigned n,n_direct;bool bypassable,no_bypass;} cases[]={
        {3,1,false,false},{9,8,false,false},{10,9,false,true},{20,18,false,false},
        {40,40,false,true},{10,9,true,false},{3,0,false,false}
    };
    for(unsigned i=0;i<sizeof(cases)/sizeof(*cases);++i){
        assert(!bg_init(&b,NULL,NULL,6));b.group[BG_SITES].count=cases[i].n;arm(&b);
        while(b.lane==BG_TCP_SITES){
            struct dpi_probe_result r=reply();
            r.exchange_ok=b.profile?cases[i].bypassable:b.h<cases[i].n_direct;
            test_reply(&b,r);
        }
        const struct bg_result *r=&b.pending[BG_TCP_SITES];unsigned y=cases[i].bypassable;
        assert(r->direct==cases[i].n_direct&&r->ok==y&&r->total==y&&r->no_bypass==cases[i].no_bypass);
        assert(r->dead+r->direct+r->total==r->hosts&&r->hosts==cases[i].n);
        bg_close(&b);
    }
}
static int fake_start(struct dpi_probes *ps,const struct dpi_leg *leg,const char *iface,uint32_t mark){
    (void)iface;(void)mark;assert(ps->legs[0].stage==DPI_PROBE_UNUSED);
    assert(leg->target.family==4&&leg->target.host[0]);
    ps->legs[0].stage=DPI_PROBE_READ;ps->legs[0].leg=*leg;
    return 0;
}
static void fake_step(struct dpi_probes *ps,unsigned i,short events,uint64_t now,dpi_probe_fn fn,void *ctx){
    (void)events;if(now<ps->legs[i].leg.deadline_ms)return;
    struct dpi_leg leg=ps->legs[i].leg;dpi_probe_cancel(ps,i);
    const struct dpi_probe_result r={.failure=DPI_PROBE_FAILURE_TIMEOUT};fn(ctx,&leg,&r,true,now);
}
static void worst_case(bool custom){
    static struct bgpick b;assert(!bg_init(&b,NULL,NULL,6));
    b.probes.quic=SSL_CTX_new(TLS_client_method());assert(b.probes.quic);
    if(custom)for(unsigned g=0;g<BG_GROUPS;++g){
        for(unsigned i=0;i<BG_HOSTS;++i)snprintf(b.group[g].hosts[i],254,"host%u.%s",i,g==BG_YOUTUBE?"googlevideo.com":"test");
        b.group[g].count=BG_HOSTS;
    }
    arm(&b);int fd[2];assert(!pipe(fd));resolved_hosts a={0};
    for(unsigned g=0;g<BG_GROUPS;++g)for(unsigned i=0;i<b.group[g].count;++i)a[g][i].family=4;
    assert(write(fd[1],a,sizeof(a))==sizeof(a));close(fd[1]);
    b.pipe=fd[0];b.resolving=true;b.end=BG_ROUND_MS;b.due=6*3600000u;
    uint64_t now=1000u*BG_DNS_SECONDS;
    unsigned slots=0,probes=0; /* scoped YouTube recipes can reject a target without network I/O */
    while(b.running){
        unsigned lane=b.lane,g=lane_group[lane],h=b.h,p=b.profile;
        assert(now<b.end&&slots<BG_ATTEMPT_LIMIT);
        struct dpi_target target=b.targets[g][h];
        if(lane>=BG_GROUPS){target.proto=17;target.variant=1;}
        bool applicable=dpi_recipe_target_allowed(&catalog[lane][p]->recipe,&target);
        bg_tick(&b,now,0,NULL,0,false,0);
        assert(b.attempts==++slots);
        assert(b.probes.sample_body_limit==(lane==BG_TCP_CDN?BG_CDN_BYTES:0));
        if(applicable){
            ++probes;assert(b.probes.legs[0].leg.target.proto==(lane<BG_GROUPS?6:17));
            assert(b.probes.legs[0].leg.target.variant==(lane<BG_GROUPS?0:1));
            b.packets+=BG_LEG_PACKET_LIMIT;assert(b.packets<BG_PACKET_LIMIT);
            bg_tick(&b,now+BG_PROBE_MS-1,0,NULL,0,false,0);
            assert(b.h==h&&b.profile==p);
            now+=BG_PROBE_MS+20;bg_tick(&b,now,0,NULL,0,false,0);
        }
        uint64_t pace=now+BG_PACE_MS;
        if(b.running){bg_tick(&b,pace-1,0,NULL,0,false,0);assert(b.attempts==slots);}
        now=pace+20;
    }
    assert(slots==(custom?2080u:1446u)&&probes==(custom?2080u:1386u)&&b.started==probes);
    assert(1000u*BG_DNS_SECONDS+slots*(BG_PROBE_MS+BG_PACE_MS+40u)<BG_ROUND_MS);
    assert(BG_COOLDOWN<=b.due&&b.earliest>=now-BG_PACE_MS-20+BG_COOLDOWN);
    for(unsigned lane=0;lane<BG_LANES;++lane){const struct bg_result *r=&b.lanes[lane].result;
        assert(r->at&&r->dead==r->hosts&&r->hosts==b.group[lane_group[lane]].count&&!r->total&&!r->direct&&!r->no_bypass);}
    uint64_t at=b.lanes[BG_TCP_SITES].result.at;
    arm(&b);b.end=now;bg_tick(&b,now,0,NULL,0,false,0);assert(!b.running&&b.lanes[BG_TCP_SITES].result.at==at);
    arm(&b);b.end=now+1000;b.packets=BG_PACKET_LIMIT;bg_tick(&b,now,0,NULL,0,false,0);assert(!b.running);
    arm(&b);b.attempts=BG_ATTEMPT_LIMIT;bg_tick(&b,now,0,NULL,0,false,0);assert(!b.running);
    bg_close(&b);SSL_CTX_free(b.probes.quic);
}
int main(void){
    static struct bgpick b;
    assert(!bg_init(&b,NULL,NULL,6));assert(b.group[BG_SITES].count==18&&b.group[BG_CDN].count==36&&b.group[BG_YOUTUBE].count==32);
    configure(&b,"sites https://secret.example/a?b=c\n",false);
    configure(&b,"youtube xx..test\n",false);configure(&b,"sites 127.0.0.1\n",false);
    configure(&b,"cdn a.test\ncdn a.test\n",false);configure(&b,"unknown a.test\n",false);
    configure(&b,"# test\ncdn a.test\ncdn b.test\nyoutube media.test",true);
    assert(b.group[BG_SITES].count==18&&b.group[BG_CDN].count==2&&b.group[BG_YOUTUBE].count==1);
    /* Resolver returned no address for host 0, but did for host 1. Only
     * the latter can have a recipe attempt. Reject a sub-24 KiB prefix. */
    arm(&b);b.lane=BG_TCP_CDN;b.targets[BG_CDN][0].family=0;
    test_reply(&b,(struct dpi_probe_result){0});
    struct dpi_probe_result r=reply();r.body_complete=false;r.unique_bytes=BG_CDN_BYTES-1;test_reply(&b,r);
    assert(b.profile==1&&b.h==1);r.unique_bytes=BG_CDN_BYTES;test_reply(&b,r);
    assert(!b.running&&!b.lanes[BG_TCP_CDN].result.dead&&b.lanes[BG_TCP_CDN].result.ok==1);
    assert(b.lanes[BG_TCP_CDN].result.unresolved==1&&b.lanes[BG_TCP_CDN].result.hosts==1);
    char json[BG_JSON_CAP];assert(bg_json(&b,json,sizeof(json))<(int)sizeof(json));
    assert(strstr(json,"\"dead\":0,\"hosts\":1,\"unresolved\":1"));
    arm(&b);b.end=10000;
    for(unsigned g=0;g<BG_GROUPS;++g)for(unsigned h=0;h<b.group[g].count;++h)b.targets[g][h].family=0;
    for(unsigned now=0;b.running&&now<5000;now+=20)bg_tick(&b,now,b.epoch,NULL,0,false,0);
    assert(!b.running&&!b.attempts);
    assert(b.lanes[BG_TCP_SITES].result.unresolved==b.group[BG_SITES].count&&
           !b.lanes[BG_TCP_SITES].result.hosts&&!b.lanes[BG_TCP_SITES].result.no_bypass);
    resolver();scoring();threshold();worst_case(false);worst_case(true);
    puts("bgpick: resolver, unresolved, full sets, control/union/dead, no-bypass threshold, freeze and budgets passed");
}
