/* Exercise production scoring/scheduling without DNS, root or external sites. */
#include "../src/bgpick.c"
#include <assert.h>
#include <stdlib.h>

static void configure(struct bgpick *b,const char *text,bool valid){
    char path[]="/tmp/bgpick-config-XXXXXX";int fd=mkstemp(path);assert(fd>=0);
    assert(write(fd,text,strlen(text))==(ssize_t)strlen(text));close(fd);
    assert((bg_init(b,NULL,path,6)==0)==valid);unlink(path);
}
static void sweep(struct bgpick *b,bool all_fail){
    b->running=true;b->lane=b->h=b->profile=b->score=0;memset(b->pending,0,sizeof(b->pending));
    while(b->running){struct dpi_leg leg={.recipe=catalog[b->lane][b->profile]->recipe};
        struct dpi_probe_result r={.status=200,.exchange_ok=true,.certificate_ok=true,.modification_applied=true};
        /* sites: control fails; both splits pass. youtube: only control passes.
         * Completed application exchange without actual modification must lose. */
        if(!b->lane&&!b->profile)r.status=451;
        if(b->lane==1)r.modification_applied=false;
        if(b->lane>=2 && leg.recipe.id!=(b->lane==2?102u:103u))r.exchange_ok=false;
        if(all_fail)r.certificate_ok=false;
        unsigned old=b->h;sample_result(b,&leg,&r,false,500);assert(old==b->h);
        sample_result(b,&leg,&r,true,501);
    }
}
static void pruning(void){
    static struct bgpick b;
    assert(!bg_init(&b,NULL,NULL,6));b.running=true;
    /* Three hosts: 2/3 for direct; a miss immediately eliminates the next
     * profile (even 2/3 would lose the tie). A still viable 3/3 must finish. */
    advance(&b,true,1);advance(&b,false,2);advance(&b,true,3);
    assert(b.profile==1&&b.pending[0].ok==2);
    advance(&b,false,4);assert(b.profile==2&&!b.h);
    advance(&b,true,5);advance(&b,true,6);assert(b.profile==2&&b.h==2);
    advance(&b,true,7);assert(b.lane==1&&b.pending[0].ok==3&&!b.lanes[0].result.at);
    for(int i=0;i<3;++i)advance(&b,true,8+i);
    assert(!b.running&&b.lanes[0].result.profile==2&&!b.lanes[2].result.at);
    assert(!b.lanes[1].result.profile&&b.lanes[1].result.ok==3);
    bg_tick(&b,20,1,NULL,0,true,0);assert(!b.running&&!b.lanes[0].result.at);
    bg_close(&b);
}
static void domains(void){
    static struct bgpick b;
    assert(!bg_init(&b,NULL,NULL,6));
    struct dpi_target t={.host="r1.googlevideo.com",.port=443,.proto=6};unsigned lane;
    b.lanes[1].result=(struct bg_result){.profile=4,.ok=1,.total=3};
    assert(bg_default(&b,&t,&lane)->id==DPI_YV_ENDHOST);
    strcpy(t.host,"youtube.com");assert(!bg_default(&b,&t,&lane));
    bg_close(&b);
}
int main(void){
    pruning();domains();
    static struct bgpick b;
    configure(&b,"sites https://secret.example/a?b=c\n",false);
    configure(&b,"youtube xx..test\n",false);configure(&b,"sites 127.0.0.1\n",false);
    configure(&b,"sites a.test\nsites a.test\n",false);
    configure(&b,"# test\nsites a.test\nsites b.test\nyoutube media.test",true);
    assert(b.group[0].count==2&&b.group[1].count==1);
    b.probes.quic=SSL_CTX_new(TLS_client_method());assert(b.probes.quic); /* capability only: no socket */
    b.epoch=1;
    struct dpi_target t={.host="r1.GOOGLEVIDEO.com.",.proto=6,.port=443,.path_epoch=1};unsigned g;
    assert(!bg_default(&b,&t,&g));sweep(&b,false);
    assert(b.lanes[0].result.ok==2&&b.lanes[0].result.total==2&&b.lanes[0].result.profile==1);
    assert(b.lanes[1].result.ok==1&&b.lanes[1].result.total==1&&b.lanes[1].result.profile==0);
    assert(!bg_default(&b,&t,&g)->count&&g==1);strcpy(t.host,"foo.media.test");assert(!bg_default(&b,&t,&g)->count&&g==1);
    strcpy(t.host,"notmedia.test");assert(bg_default(&b,&t,&g)->id==5&&g==0);
    strcpy(t.host,"youtube.com.example");assert(bg_default(&b,&t,&g)->id==5&&g==0);
    t.proto=17;assert(!bg_default(&b,&t,&g));t.variant=1;
    assert(bg_default(&b,&t,&g)->id==102&&g==2);strcpy(t.host,"foo.media.test");assert(bg_default(&b,&t,&g)->id==103&&g==3);
    t.variant=2;assert(!bg_default(&b,&t,&g));t.proto=6;t.path_epoch=9;assert(!bg_default(&b,&t,&g));t.path_epoch=1;t.port=8443;assert(!bg_default(&b,&t,&g));
    b.earliest=900001;b.due=21600001;
    for(int i=0;i<20;++i)bg_health(&b,0,1,false,1000);
    assert(b.lanes[0].observations==1&&b.due==21600001);
    for(int i=2;i<=4;++i)bg_health(&b,0,(uint64_t)i,true,1000);
    assert(b.due==b.earliest);
    /* Neither interrupted samples nor an old epoch publish a partial winner. */
    b.running=true;b.end=600;bg_tick(&b,600,1,NULL,123,false,0);
    assert(!b.running&&b.lanes[0].result.profile==1);
    b.running=true;b.end=2000;b.packets=BG_PACKET_LIMIT;bg_tick(&b,700,1,NULL,123,false,0);assert(!b.running);
    b.running=true;b.packets=0;b.attempts=BG_ATTEMPT_LIMIT;bg_tick(&b,1000,1,NULL,123,false,0);
    assert(!b.running&&b.lanes[0].result.profile==1);
    sweep(&b,true);assert(!b.lanes[0].result.ok&&b.lanes[0].result.total==2);
    char json[640];assert(bg_json(&b,json,sizeof(json))<(int)sizeof(json));assert(strstr(json,"\"quic\":{\"sites\":"));assert(strstr(json,"\"name\":null,\"ok\":0,\"total\":2"));
    bg_reset(&b,3000);assert(!b.lanes[0].result.at&&b.due==900001);
    bg_tick(&b,900000,2,NULL,123,false,0);assert(!b.running);
    bg_tick(&b,900001,2,NULL,123,true,0);assert(!b.running);
    /* Read the resolver pipe using a synthetic reply. Invalid addresses fail
     * equally for all candidates; no socket is opened. */
    int fd[2];assert(!pipe(fd));struct addr addresses[2][BG_SAMPLE]={0};
    assert(write(fd[1],addresses,sizeof(addresses))==sizeof(addresses));close(fd[1]);
    b.pipe=fd[0];b.running=b.resolving=true;b.end=100000;b.lane=b.h=b.profile=b.score=b.packets=b.pace=b.attempts=0;memset(b.pending,0,sizeof(b.pending));
    bg_tick(&b,800,2,NULL,123,false,0);assert(!b.resolving&&b.h==1&&!b.targets[0][0].family);
    for(unsigned i=1;b.running;++i){assert(i<BG_ATTEMPT_LIMIT);bg_tick(&b,800+200*i,2,NULL,123,false,0);}
    assert(b.attempts==59 && b.lanes[3].result.at); /* 12x2 + 13 + 7x2 + 8 shapes x hosts */
    bg_close(&b);SSL_CTX_free(b.probes.quic);puts("bgpick: independent winners, control/ties, zero evidence, suffix scope, config, cooldown, DNS and budgets passed");
}
