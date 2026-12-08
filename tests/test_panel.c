/* Exercise the live engine control channel without networking or privileges. */
#define main live_main
#include "../src/live.c"
#undef main
#include <assert.h>
#include <fcntl.h>

static void request(struct live *l,int pair[2],char op,const char *expected) {
    char line[BG_JSON_CAP+128]={0};
    assert(write(pair[0],&op,1)==1);
    assert(panel_command(l,pair[1])>0);
    assert(read(pair[0],line,sizeof(line)-1)==(ssize_t)strlen(expected));
    assert(!strcmp(line,expected));
}
/* Test the actual live result handler without NFQUEUE, privileged sockets or external peers. */
static struct dpi_recipe recipe_for(uint8_t proto,unsigned id){
    struct dpi_recipe pool[DPI_MAX_CANDIDATES];unsigned n=dpi_compose(proto,NULL,pool);
    for(unsigned i=0;i<n;++i)if(pool[i].id==id)return pool[i];
    assert(!"missing fixture recipe");return (struct dpi_recipe){0};
}
static struct dpi_leg episode(struct live *l,struct dpi_target t,unsigned recipe,uint64_t now){
    l->target=t;l->job=l->baseline=true;l->winner=l->bulk=false;l->direct=(struct dpi_probe_result){0};
    l->started=now;l->deadline=now+100;l->count=l->next=1;
    struct dpi_leg leg={.id=2,.target=t,.recipe=recipe_for(t.proto,recipe),.deadline_ms=l->deadline,.used=true};
    l->picker.legs[0]=leg;return leg;
}
static void direct(struct live *l,const struct dpi_leg *leg,const struct dpi_probe_result *r,uint64_t now){
    const struct dpi_leg control={.target=leg->target};probe_event(l,&control,r,true,now);
}
static void evidence_cases(struct live *l){
    static const struct {const char *host;unsigned recipe,status;uint64_t bytes;} cases[]={
        {"googleads.g.doubleclick.net",2,301,0},{"static.doubleclick.net",2,301,251},
        {"static.doubleclick.net",101,301,251},{"accounts.youtube.com",2,404,17},
        {"accounts.youtube.com",101,404,1561},{"gateway.discord.gg",4,404,9},
        {"status.discord.com",4,301,0},{"status.discord.com",101,301,251},
        {"discord.com",101,200,66530},{"rr.googlevideo.com",2,206,3},
        {"rr.googlevideo.com",2,206,65536},
    };
    struct dpi_target targets[sizeof(cases)/sizeof(*cases)];
    struct dpi_probe_result silent={.failure=DPI_PROBE_FAILURE_TIMEOUT};
    for(unsigned i=0;i<sizeof(cases)/sizeof(*cases);++i){
        bool quic=cases[i].recipe==101;
        struct dpi_target t={.family=4,.proto=quic?17:6,.variant=quic?1:0,.port=443,.path_epoch=42,.address={192,0,2,1+i}};
        strcpy(t.host,cases[i].host);targets[i]=t;
        struct dpi_leg leg=episode(l,t,cases[i].recipe,100);
        if(i&1)silent.failure=DPI_PROBE_FAILURE_TRANSPORT;else silent.failure=DPI_PROBE_FAILURE_TIMEOUT;
        direct(l,&leg,&silent,101);assert(l->job&&!l->baseline);
        struct dpi_probe_result reply={.status=cases[i].status,.unique_bytes=cases[i].bytes,.body_complete=true,
            .certificate_ok=true,.tls_exchange_ok=true,.exchange_ok=true,.modification_applied=true};
        probe_event(l,&leg,&reply,false,102);assert(!l->winner&&l->picker.legs[0].used);
        probe_event(l,&leg,&reply,true,103);
        round_start(l,200); /* A completed HTTP candidate must not fall through to exhaustion. */
        const struct dpi_cache_entry *c=dpi_pick_cached(&l->picker,&t,200);
        assert(!l->job&&l->winner&&c&&c->confirmed&&!c->exhaustions&&c->winner.id==leg.recipe.id);
        assert(c->evidence.reason==DPI_R_CONFIRMED&&c->evidence.status==cases[i].status&&c->evidence.bytes==cases[i].bytes);
        unsigned stage=i==9?DPI_STAGE_HANDSHAKE:DPI_STAGE_BODY;
        assert(c->history.outcomes[0].stage==stage);
    }
    struct dpi_target t={.host="rr2.googlevideo.com",.family=4,.proto=6,.port=443,.path_epoch=42,.address={192,0,2,19}};
    struct dpi_leg leg=episode(l,t,2,200);direct(l,&leg,&silent,201);
    const struct dpi_probe_result tls={.certificate_ok=true,.tls_exchange_ok=true,.handshake_only=true,.modification_applied=true};
    probe_event(l,&leg,&tls,true,202);
    const struct dpi_cache_entry *c=dpi_pick_cached(&l->picker,&t,203);
    assert(!l->job&&c&&!c->confirmed&&c->winner.id==2&&c->evidence.reason==DPI_R_HANDSHAKE_ONLY);
    assert(c->expires_ms==202+DPI_PROVISIONAL_MS);
    assert(!dpi_pick_cached(&l->picker,&t,202+DPI_PROVISIONAL_MS));

    /* A TLS handshake completed before the deadline can still serve as a trial if HTTP times out. */
    struct dpi_target delayed={.host="status.discord.com",.family=4,.proto=17,.variant=1,.port=443,.path_epoch=42,.address={192,0,2,20}};
    leg=episode(l,delayed,101,200);direct(l,&leg,&silent,201);
    struct dpi_probe_result timeout=tls;timeout.failure=DPI_PROBE_FAILURE_TIMEOUT;timeout.handshake_ms=220;
    probe_event(l,&leg,&timeout,true,300);
    c=dpi_pick_cached(&l->picker,&delayed,301);assert(c&&!c->confirmed&&c->evidence.reason==DPI_R_HANDSHAKE_ONLY);

    /* The selected QUIC recipe is usable only for exactly the learned tuple. */
    struct dpi_target discord=targets[8],other=discord;
    assert(dpi_pick_cached(&l->picker,&discord,301)->winner.id==101);
    other.path_epoch++;assert(!dpi_pick_cached(&l->picker,&other,301));other=discord;
    other.variant=2;assert(!dpi_pick_cached(&l->picker,&other,301));other=discord;
    other.proto=6;other.variant=0;assert(!dpi_pick_cached(&l->picker,&other,301));other=discord;
    other.address[3]++;assert(!dpi_pick_cached(&l->picker,&other,301));

    char dir[]="/tmp/recheck-panel-checkpoint-XXXXXX",parent[160],path[200];assert(mkdtemp(dir));
    snprintf(parent,sizeof(parent),"%s/recheck",dir);snprintf(path,sizeof(path),"%s/recheck.checkpoint",parent);
    l->state=path;
    /* Even a busy loop must commit the first snapshot; no 5-minute startup delay. */
    l->job=true;checkpoint_tick(l,310,1000000);assert(access(path,F_OK)<0&&errno==ENOENT);
    checkpoint_tick(l,10310,1010000);assert(!l->state_dirty&&!access(path,F_OK));l->job=false;
    l->state_dirty=true;checkpoint_tick(l,10311,1010001);assert(l->state_dirty); /* write throttled */
    struct dpi_picker loaded;dpi_picker_init(&loaded);
    assert(!dpi_state_load(path,&loaded,43,20,1010001));
    assert(dpi_state_load(path,&loaded,42,20,1010001)==(int)(sizeof(cases)/sizeof(*cases)+2));
    c=dpi_pick_cached(&loaded,&discord,20);assert(c&&c->confirmed&&c->winner.id==101&&c->evidence.reason==DPI_R_CONFIRMED);
    assert(c->evidence.status==200&&c->evidence.bytes==66530);
    c=dpi_pick_cached(&loaded,&t,20);assert(c&&!c->confirmed&&c->winner.id==2);
    dpi_picker_free(&loaded);assert(!unlink(path));assert(!rmdir(parent));assert(!rmdir(dir));
    l->state=NULL;l->state_next_ms=0;dpi_picker_reset(&l->picker);

    /* Guard cases: same control response, missing modification, incomplete body, untrusted TLS. */
    const unsigned codes[]={301,404,200,206};
    for(unsigned i=0;i<sizeof(codes)/sizeof(*codes);++i){
        leg=episode(l,discord,101,400);
        struct dpi_probe_result reply={.status=codes[i],.unique_bytes=i*251,.body_complete=true,
            .certificate_ok=true,.tls_exchange_ok=true,.exchange_ok=true};
        direct(l,&leg,&reply,401);assert(l->job&&!l->baseline);
        reply.modification_applied=true;probe_event(l,&leg,&reply,true,402);
        c=dpi_pick_slot(&l->picker,&discord);assert(!l->job&&!c->winner.id&&!c->exhaustions&&c->evidence.reason==DPI_R_UNSUITABLE);
    }
    for(unsigned i=0;i<3;++i){
        leg=episode(l,discord,101,500);direct(l,&leg,&silent,501);
        struct dpi_probe_result reply={.status=404,.unique_bytes=65536,.body_complete=i!=1,.certificate_ok=i!=2,
            .tls_exchange_ok=true,.exchange_ok=true,.modification_applied=i!=0};
        probe_event(l,&leg,&reply,true,502);
        assert(!l->winner&&!dpi_pick_cached(&l->picker,&discord,503)&&l->job);
    }
    round_start(l,600);assert(!l->job&&dpi_pick_slot(&l->picker,&discord)->exhaustions==1);
    leg=episode(l,discord,101,700);direct(l,&leg,&tls,701);
    assert(!l->job&&!dpi_pick_cached(&l->picker,&discord,702));
    leg=episode(l,discord,101,800);direct(l,&leg,&silent,801);
    struct dpi_leg mismatch=leg;mismatch.target.variant=2;
    probe_event(l,&mismatch,&tls,true,802);assert(!l->winner&&l->picker.legs[0].used);
    mismatch=leg;mismatch.target.path_epoch++;
    probe_event(l,&mismatch,&tls,true,802);assert(!l->winner&&l->picker.legs[0].used);
    bulk_stop(l);dpi_picker_reset(&l->picker);
    puts("live HTTP 301/404, handshake trial, exact QUIC key and checkpoint scheduling passed");
}
static void volume_cases(struct live *l){
    const struct dpi_probe_result stall={.status=200,.unique_bytes=18*1024,
        .failure=DPI_PROBE_FAILURE_TIMEOUT,.tls_exchange_ok=true,.certificate_ok=true,.volume_stalled=true};
    const struct dpi_probe_result large={.status=206,.unique_bytes=25*1024,.volume_ok=true,
        .tls_exchange_ok=true,.certificate_ok=true,.exchange_ok=true,.modification_applied=true};
    for(unsigned i=0;i<5;++i){
        struct dpi_target t={.host="volume.example",.family=4,.proto=6,.port=8443,.path_epoch=42,.address={192,0,2,30+i}};
        struct dpi_leg leg=episode(l,t,2,1000);leg.volume=l->volume=true;
        const struct dpi_leg control={.target=t,.volume=true};
        struct dpi_probe_result direct_reply=stall;
        if(i==3)direct_reply=(struct dpi_probe_result){.status=200,.unique_bytes=18*1024,
            .tls_exchange_ok=true,.certificate_ok=true,.exchange_ok=true,.body_complete=true};
        if(i==4)direct_reply=large;
        probe_event(l,&control,&direct_reply,true,1001);
        assert(l->job==(i<3)&&!l->baseline);
        struct dpi_probe_result candidate=large;
        if(i==1)candidate.modification_applied=false;
        if(i==2){candidate.volume_ok=false;candidate.unique_bytes=24*1024;candidate.body_complete=true;}
        probe_event(l,&leg,&candidate,true,1002);round_start(l,1003);
        const struct dpi_cache_entry *c=dpi_pick_slot(&l->picker,&t);
        assert(c->confirmed==(i==0)&&!l->job);
        if(!i){assert(c->evidence.reason==DPI_R_TCP_1620_CONFIRMED&&!dpi_pick_family_count(&l->picker));}
        else if(i<3){
            assert(c->evidence.reason==DPI_R_TCP_1620&&c->evidence.bytes==18*1024&&!c->winner.id);
            assert(dpi_pick_cooling(&l->picker,&t,1004+60000));
        }else assert(c->evidence.reason==(i==3?DPI_R_TCP_1620_UNVERIFIED:DPI_R_DIRECT_BODY));
    }
    char path[]="/tmp/recheck-volume-XXXXXX";int fd=mkstemp(path);assert(fd>=0);close(fd);
    assert(!dpi_state_save(path,&l->picker,1020,1000000));
    struct dpi_picker loaded;dpi_picker_init(&loaded);assert(dpi_state_load(path,&loaded,42,1020,1000000)==5);
    struct dpi_target t={.host="volume.example",.family=4,.proto=6,.port=8443,.path_epoch=42,.address={192,0,2,31}};
    assert(dpi_pick_cooling(&loaded,&t,70000));
    dpi_picker_free(&loaded);unlink(path);dpi_picker_reset(&l->picker);
    puts("TCP 16–20 proof threshold, no-bypass and persisted cooldown passed");
}
/* RFC 9001 Initial for example.com. Batch verdicts into memory: no kernel
 * queue, raw socket, TLS client or peer is involved. */
static void cold_quic(void){
    static struct live l;
    dpi_monitor_init(&l.monitor,42);dpi_picker_init(&l.picker);
    assert(!bg_init(&l.bg,NULL,NULL,6));l.learn=true;l.bg.epoch=42;
    l.queue.fd=-1;l.queue.batching=true;
    uint8_t bytes[1228]={0x45,0,4,0xcc,0,0,0,0,64,17,0,0,192,0,2,1,192,0,2,2,
                         0xc3,0x50,1,0xbb,4,0xb8};
    FILE *f=fopen("tests/fixtures/quic-rfc9001-client.hex","r");assert(f);
    unsigned val;for(size_t i=28;i<sizeof(bytes);++i){assert(fscanf(f,"%2x",&val)==1);bytes[i]=(uint8_t)val;}
    fclose(f);assert(!dpi_packet_checksums(bytes,sizeof(bytes)));
    struct dpi_nfq_packet q={.id=1,.tracked=true,.payload=bytes,.length=sizeof(bytes)};
    l.bg.lanes[0].result=(struct bg_result){.profile=1,.ok=1,.total=1,.at=1};
    assert(queued(&l,&q)==NF_ACCEPT&&!l.modified); /* only TCP was measured */
    l.bg.lanes[BG_QUIC_SITES].result=(struct bg_result){.profile=5,.ok=1,.total=1,.at=1}; /* quic-split */
    assert(queued(&l,&q)==DPI_NFQ_DEFER&&l.modified==1&&l.queue.out_length>sizeof(bytes));
    assert(!l.job&&!l.probes_started&&l.generated==1);
    bg_reset(&l.bg,0);assert(queued(&l,&q)==NF_ACCEPT&&l.modified==1);
    /* Marked sample: success is credited only to the matching private leg.
     * At the packet cap, the unmodified Initial must not earn that credit. */
    struct pkt tuple;assert(!pkt_parse(bytes,sizeof(bytes),&tuple));
    struct dpi_probe *probe=&l.bg.probes.legs[0];probe->stage=DPI_PROBE_TLS;
    probe->leg.target=(struct dpi_target){.proto=17,.variant=1,.family=4,.port=443};
    memcpy(probe->leg.target.address,tuple.dst,16);memcpy(probe->local_address,tuple.src,16);
    probe->local_port=tuple.sport;probe->leg.recipe=recipe_for(17,103);
    l.bg.running=true;q.mark=l.probe_mark=0x1000;l.bg.packets=BG_PACKET_LIMIT-1;
    assert(queued(&l,&q)==NF_ACCEPT&&!probe->modification_applied);
    l.bg.packets=0;assert(queued(&l,&q)==DPI_NFQ_DEFER&&probe->modification_applied);
    assert(l.bg.packets==2&&!l.probes.legs[0].modification_applied);
    l.bg.leg_packets=BG_LEG_PACKET_LIMIT-1;probe->modification_applied=false;
    assert(queued(&l,&q)==NF_ACCEPT&&!probe->modification_applied&&l.bg.leg_packets==BG_LEG_PACKET_LIMIT);
    dpi_nfq_close(&l.queue);bg_close(&l.bg);dpi_monitor_free(&l.monitor);dpi_picker_free(&l.picker);
}
int main(void) {
    cold_quic();
    static struct live l;
    int pair[2];assert(!socketpair(AF_UNIX,SOCK_STREAM,0,pair));
    char path[]="/tmp/recheck-panel-XXXXXX";int file=mkstemp(path);assert(file>=0);close(file);
    l.queue.fd=dup(pair[0]);l.watch.fd=dup(pair[1]);
    for(unsigned i=0;i<DPI_MAX_LEGS;++i)l.probes.legs[i].fd=-1;
    dpi_monitor_init(&l.monitor,42);dpi_picker_init(&l.picker);
    evidence_cases(&l);
    volume_cases(&l);
    struct dpi_cache_entry entry={.used=true,.target={.host="unit.example",.family=4,.proto=6,.path_epoch=42},.winner={.id=1},.expires_ms=1000};
    dpi_pick_restore(&l.picker,&entry);l.job=true;l.state_dirty=true;
    l.queue.received=4000000000ULL;l.queue.verdicts=4000000000ULL;l.watch.received=123;l.watch.verdicts=123;l.probes_started=5;
    const char *empty="4000000000 123 4000000123 5 "
        "{\"sites\":{\"name\":null,\"ok\":0,\"total\":0,\"direct\":0,\"dead\":0,\"hosts\":0,\"unresolved\":0,\"at\":0,\"no_bypass\":false},"
        "\"youtube\":{\"name\":null,\"ok\":0,\"total\":0,\"direct\":0,\"dead\":0,\"hosts\":0,\"unresolved\":0,\"at\":0,\"no_bypass\":false},"
        "\"cdn\":{\"name\":null,\"ok\":0,\"total\":0,\"direct\":0,\"dead\":0,\"hosts\":0,\"unresolved\":0,\"at\":0,\"no_bypass\":false,\"freeze_checked\":false},"
        "\"quic\":null,\"running\":false,\"phase\":\"disabled\"}\n";
    request(&l,pair,'I',empty);
    assert(!bg_init(&l.bg,NULL,NULL,6));l.bg.probes.quic=SSL_CTX_new(TLS_client_method());assert(l.bg.probes.quic);
    l.bg.lanes[BG_TCP_CDN].result=(struct bg_result){.profile=1,.ok=2,.total=3,.direct=30,.dead=1,.hosts=34,.unresolved=2,.at=123};
    l.bg.lanes[BG_QUIC_YOUTUBE].result=(struct bg_result){.direct=32,.hosts=32,.at=123,.no_bypass=true};
    char line[BG_JSON_CAP+128]={0};
    assert(write(pair[0],"I",1)==1&&panel_command(&l,pair[1])>0);
    ssize_t got=read(pair[0],line,sizeof(line)-1);assert(got>0&&line[got-1]=='\n');
    assert(strstr(line,"4000000000 123 4000000123 5 {\"sites\":"));
    assert(strstr(line,"\"cdn\":{\"name\":\"fake-md5+split\",\"ok\":2,\"total\":3,\"direct\":30,\"dead\":1,\"hosts\":34,\"unresolved\":2,\"at\":123,\"no_bypass\":false,\"freeze_checked\":true}"));
    assert(strstr(line,"\"quic\":{\"sites\":{")&&strstr(line,"\"name\":\"direct\",\"ok\":0,\"total\":0,\"direct\":32,\"dead\":0,\"hosts\":32,\"unresolved\":0,\"at\":123,\"no_bypass\":true"));
    SSL_CTX_free(l.bg.probes.quic);l.bg.probes.quic=NULL;l.bg.hours=0;
    char dir[]="/tmp/recheck-panel-dir-XXXXXX";assert(mkdtemp(dir));l.state=dir;request(&l,pair,'F',"error\n");assert(dpi_pick_cached(&l.picker,&entry.target,1));
    assert(!rmdir(dir));l.state=path;l.migrations.jobs[0].stage=DPI_MIGRATION_QUERY;request(&l,pair,'F',"busy\n");assert(!access(path,F_OK));
    l.migrations.jobs[0].stage=DPI_MIGRATION_UNUSED;request(&l,pair,'F',"ok\n");
    assert(access(path,F_OK)<0 && errno==ENOENT);assert(!dpi_pick_cached(&l.picker,&entry.target,1));
    assert(!l.job && !l.state_dirty && l.monitor.path_epoch==42 && fcntl(l.queue.fd,F_GETFD)>=0 && fcntl(l.watch.fd,F_GETFD)>=0);
    request(&l,pair,'I',empty);request(&l,pair,'F',"ok\n");
    dpi_monitor_free(&l.monitor);dpi_picker_free(&l.picker);close(l.queue.fd);close(l.watch.fd);close(pair[0]);close(pair[1]);
    puts("live panel counters and checkpoint reset passed");return 0;
}
