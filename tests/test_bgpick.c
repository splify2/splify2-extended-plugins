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
    b->running=true;b->g=b->h=b->profile=0;memset(b->score,0,sizeof(b->score));
    while(b->running){struct dpi_leg leg={.recipe=profiles[b->profile].recipe};
        struct dpi_probe_result r={.status=200,.exchange_ok=true,.certificate_ok=true,.modification_applied=true};
        /* sites: control fails; both splits pass. youtube: only control passes.
         * Completed application exchange without actual modification must lose. */
        if(!b->g&&!b->profile)r.status=451;
        if(b->g)r.modification_applied=false;
        if(all_fail)r.certificate_ok=false;
        unsigned old=b->h;sample_result(b,&leg,&r,false,500);assert(old==b->h);
        sample_result(b,&leg,&r,true,501);
    }
}
int main(void){
    static struct bgpick b;
    configure(&b,"sites https://secret.example/a?b=c\n",false);
    configure(&b,"youtube xx..test\n",false);configure(&b,"sites 127.0.0.1\n",false);
    configure(&b,"sites a.test\nsites a.test\n",false);
    configure(&b,"# test\nsites a.test\nsites b.test\nyoutube media.test",true);
    assert(b.group[0].count==2&&b.group[1].count==1);
    struct dpi_target t={.host="r1.GOOGLEVIDEO.com.",.proto=6,.port=443};unsigned g;
    assert(!bg_default(&b,&t,&g));sweep(&b,false);
    assert(b.group[0].result.ok==2&&b.group[0].result.total==2&&b.group[0].result.profile==1);
    assert(b.group[1].result.ok==1&&b.group[1].result.total==1&&b.group[1].result.profile==0);
    assert(!bg_default(&b,&t,&g)->count&&g==1);strcpy(t.host,"foo.media.test");assert(!bg_default(&b,&t,&g)->count&&g==1);
    strcpy(t.host,"notmedia.test");assert(bg_default(&b,&t,&g)->id==1&&g==0);
    strcpy(t.host,"youtube.com.example");assert(bg_default(&b,&t,&g)->id==1&&g==0);
    t.proto=17;assert(!bg_default(&b,&t,&g));t.proto=6;t.port=8443;assert(!bg_default(&b,&t,&g));
    b.earliest=900001;b.due=21600001;
    for(int i=0;i<20;++i)bg_health(&b,0,1,false,1000);
    assert(b.group[0].observations==1&&b.due==21600001);
    for(int i=2;i<=4;++i)bg_health(&b,0,(uint64_t)i,true,1000);
    assert(b.due==b.earliest);
    /* Neither interrupted samples nor an old epoch publish a partial winner. */
    b.running=true;b.end=600;bg_tick(&b,600,1,NULL,123,false,0);
    assert(!b.running&&b.group[0].result.profile==1);
    b.running=true;b.end=2000;b.packets=512;bg_tick(&b,700,1,NULL,123,false,0);assert(!b.running);
    sweep(&b,true);assert(!b.group[0].result.ok&&b.group[0].result.total==2);
    char json[320];bg_json(&b,json,sizeof(json));assert(strstr(json,"\"name\":null,\"ok\":0,\"total\":2"));
    bg_reset(&b,3000);assert(!b.group[0].result.at&&b.due==900001);
    bg_tick(&b,900000,2,NULL,123,false,0);assert(!b.running);
    bg_tick(&b,900001,2,NULL,123,true,0);assert(!b.running);
    /* Read the resolver pipe using a synthetic reply. Invalid addresses fail
     * equally for all candidates; no socket is opened. */
    int fd[2];assert(!pipe(fd));struct addr addresses[2][BG_SAMPLE]={0};
    assert(write(fd[1],addresses,sizeof(addresses))==sizeof(addresses));close(fd[1]);
    b.pipe=fd[0];b.running=b.resolving=true;b.end=10000;b.g=b.h=b.profile=b.packets=b.pace=0;
    bg_tick(&b,800,2,NULL,123,false,0);assert(!b.resolving&&b.h==1&&!b.targets[0][0].family);
    for(unsigned i=1;b.running;++i){assert(i<20);bg_tick(&b,800+200*i,2,NULL,123,false,0);}
    bg_close(&b);puts("bgpick: independent winners, control/ties, zero evidence, suffix scope, config, cooldown, DNS and budgets passed");
}
