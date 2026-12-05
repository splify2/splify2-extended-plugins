/* Exercise the live engine control channel without networking or privileges. */
#define main live_main
#include "../src/live.c"
#undef main
#include <assert.h>
#include <fcntl.h>

static void request(struct live *l,int pair[2],char op,const char *expected) {
    char line[128]={0};
    assert(write(pair[0],&op,1)==1);
    assert(panel_command(l,pair[1])>0);
    assert(read(pair[0],line,sizeof(line)-1)==(ssize_t)strlen(expected));
    assert(!strcmp(line,expected));
}
/* Проверяем обработчик живого движка без NFQUEUE, соединений и подмены времени ОС. */
static void evidence_cases(struct live *l,const char *path){
    const unsigned codes[]={403,404,302,200,206};
    struct dpi_target targets[4];
    for(unsigned key=0;key<4;++key){
        struct dpi_target t={.family=4,.proto=(key&1)?17:6,.variant=(key&1),.port=443,.path_epoch=42,.address={192,0,2,1}};
        strcpy(t.host,key>=2?"rr.googlevideo.com":"www.youtube.com");targets[key]=t;
        struct dpi_recipe pool[DPI_MAX_CANDIDATES];assert(dpi_compose(t.proto,NULL,pool));
        const struct dpi_leg direct={.target=t};
        struct dpi_leg leg={.id=2,.target=t,.recipe=pool[0],.deadline_ms=1000,.used=true};
        for(unsigned i=0;i<sizeof(codes)/sizeof(*codes);++i){
            struct dpi_probe_result reply={.certificate_ok=true,.tls_exchange_ok=true,.status=codes[i]};
            if(reply.status==200||reply.status==206){reply.unique_bytes=i==3?0:65535;reply.body_complete=reply.exchange_ok=true;}
            l->job=l->baseline=true;l->bulk=(i==2);l->winner=false;
            probe_event(l,&direct,&reply,false,100);assert(l->job&&l->baseline);
            probe_event(l,&direct,&reply,true,101);assert(l->job&&!l->baseline);
            reply.modification_applied=true;l->picker.legs[0]=leg;
            probe_event(l,&leg,&reply,false,102);assert(!l->winner&&l->picker.legs[0].used);
            probe_event(l,&leg,&reply,true,103);
            struct dpi_cache_entry *c=dpi_pick_slot(&l->picker,&t);
            assert(!l->job&&!l->picker.legs[0].used&&!c->confirmed&&!c->winner.id);
            assert(c->evidence.reason==DPI_R_UNSUITABLE&&c->evidence.status==codes[i]&&c->evidence.recipe==leg.recipe.id);
            struct dpi_mod_history empty={0};assert(!memcmp(&empty,&c->history,sizeof(empty)));
        }
        l->job=true;l->bulk=false;l->direct=(struct dpi_probe_result){0};
        struct dpi_probe_result proof={.certificate_ok=true,.handshake_only=true};
        if(key==0){proof=(struct dpi_probe_result){.status=206,.certificate_ok=true,.body_complete=true,.exchange_ok=true,
            .tls_exchange_ok=true,.modification_applied=true,.unique_bytes=65536};l->picker.legs[0]=leg;
            probe_event(l,&leg,&proof,true,200);assert(dpi_pick_slot(&l->picker,&t)->confirmed);
        }else if(key==1){proof=(struct dpi_probe_result){.status=200,.certificate_ok=true,.body_complete=true,.exchange_ok=true,
            .tls_exchange_ok=true,.unique_bytes=65536};probe_event(l,&direct,&proof,true,200);
        }else if(key==2){
            struct dpi_cache_entry *old=dpi_pick_slot(&l->picker,&t);old->winner=pool[0];old->expires_ms=500;old->learned_until_ms=1000;
            probe_event(l,&direct,&proof,true,200);assert(!dpi_pick_exact_prior(&l->picker,&t,201));}
        else{l->direct.failure=DPI_PROBE_FAILURE_TIMEOUT;proof.modification_applied=true;
            l->picker.legs[0]=leg;probe_event(l,&leg,&proof,true,200);}
        assert(!l->job);
    }
    assert(!dpi_state_save(path,&l->picker,201,1000000));dpi_picker_reset(&l->picker);
    assert(dpi_state_load(path,&l->picker,42,1,1000001)==4);
    const enum dpi_reason expected[]={DPI_R_CONFIRMED,DPI_R_DIRECT_BODY,DPI_R_HANDSHAKE_ONLY,DPI_R_HANDSHAKE_ONLY};
    for(unsigned key=0;key<4;++key){const struct dpi_cache_entry *c=dpi_pick_slot(&l->picker,&targets[key]);
        assert(c->confirmed==(key==0)&&c->evidence.reason==expected[key]);
        assert((c->evidence.recipe==0)==(key==1||key==2));assert(c->evidence.bytes==(key<2?65536:0));}
    dpi_picker_reset(&l->picker);
    assert(dpi_state_load(path,&l->picker,42,10,1000000+DPI_TLS_LEARNED_MS+1)==1);
    assert(dpi_pick_count(&l->picker)==1&&!dpi_pick_slot(&l->picker,&targets[0])->evidence.reason);
    dpi_picker_reset(&l->picker);
}
int main(void) {
    static struct live l;
    int pair[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
    char path[]="/tmp/recheck-panel-XXXXXX";int file=mkstemp(path);assert(file>=0);close(file);
    l.queue.fd=dup(pair[0]);l.watch.fd=dup(pair[1]);
    for(unsigned i=0;i<DPI_MAX_LEGS;++i)l.probes.legs[i].fd=-1;
    dpi_monitor_init(&l.monitor,42);dpi_picker_init(&l.picker);
    evidence_cases(&l,path);
    struct dpi_cache_entry entry={.used=true,.target={.host="unit.example",.family=4,.proto=6,.path_epoch=42},.winner={.id=1},.expires_ms=1000};
    dpi_pick_restore(&l.picker,&entry);l.job=true;l.state_dirty=true;
    l.queue.received=4000000000ULL;l.queue.verdicts=4000000000ULL;l.watch.received=123;l.watch.verdicts=123;l.probes_started=5;
    request(&l,pair,'I',"4000000000 123 4000000123 5\n");
    char dir[]="/tmp/recheck-panel-dir-XXXXXX";assert(mkdtemp(dir));l.state=dir;request(&l,pair,'F',"error\n");assert(dpi_pick_cached(&l.picker,&entry.target,1));
    assert(!rmdir(dir));l.state=path;l.migrations.jobs[0].stage=DPI_MIGRATION_QUERY;request(&l,pair,'F',"busy\n");assert(!access(path,F_OK));
    l.migrations.jobs[0].stage=DPI_MIGRATION_UNUSED;request(&l,pair,'F',"ok\n");
    assert(access(path,F_OK)<0 && errno==ENOENT);assert(!dpi_pick_cached(&l.picker,&entry.target,1));
    assert(!l.job && !l.state_dirty && l.monitor.path_epoch==42 && fcntl(l.queue.fd,F_GETFD)>=0 && fcntl(l.watch.fd,F_GETFD)>=0);
    request(&l,pair,'I',"4000000000 123 4000000123 5\n");request(&l,pair,'F',"ok\n");
    dpi_monitor_free(&l.monitor);dpi_picker_free(&l.picker);close(l.queue.fd);close(l.watch.fd);close(pair[0]);close(pair[1]);
    puts("live panel counters and checkpoint reset passed");return 0;
}
