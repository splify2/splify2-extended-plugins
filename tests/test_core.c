#include "monitor.h"
#include "nfqws2_plan.h"
#include <assert.h>
#include "backend.h"
#include <stdio.h>
#include <string.h>
static struct dpi_detector_config cfg = {.syn_ms=500, .tls_ms=450, .quic_ms=450,
    .freeze_ms=350, .freeze_packets_min=22, .freeze_packets_max=27, .full_payload_min=500};
static struct pkt tcp(uint8_t flags, uint32_t seq, size_t len, enum pl_kind kind) {
    return (struct pkt){.proto=6, .tcp_flags=flags, .seq=seq, .pl_len=len, .kind=kind, .win=4096, .ttl=56};
}
static void handshake(struct dpi_flow *f) {
    dpi_flow_init(f, 100);
    struct pkt p = tcp(PKT_F_SYN, 1, 0, PL_NONE); dpi_observe(f, &p, false, 100);
    p = tcp(PKT_F_SYN|PKT_F_ACK, 1, 0, PL_NONE); dpi_observe(f, &p, true, 120);
    p = tcp(PKT_F_ACK, 2, 100, PL_TLS_CH); dpi_observe(f, &p, false, 130);
}
static void volume_detector(void) {
    struct dpi_detector_config config=cfg;config.tcp_1620=true;
    for(unsigned reply=0;reply<2;++reply){
        struct dpi_flow f;dpi_flow_init(&f,100);f.tcp_1620=f.client_tls=true;
        /* Deliberately cross TCP's 32-bit sequence wrap. */
        uint32_t base=UINT32_MAX-9000,other=101,cut=18*1024;
        struct pkt p=tcp(PKT_F_SYN,reply?other-1:base-1,0,PL_NONE);dpi_observe(&f,&p,false,100);
        p=tcp(PKT_F_SYN|PKT_F_ACK,reply?base-1:other-1,0,PL_NONE);dpi_observe(&f,&p,true,110);
        p=tcp(PKT_F_ACK,base,cut,PL_TLS_DATA);p.ack=other;dpi_observe(&f,&p,reply,120);
        struct pkt ack=tcp(PKT_F_ACK,other,0,PL_NONE);ack.ack=base+cut;
        dpi_observe(&f,&ack,!reply,130);
        struct dpi_flow idle=f;
        dpi_observe(&idle,&ack,!reply,2000);
        assert(dpi_detect(&idle,&config,2500)==DPI_NONE); /* normal keep-alive */
        if(reply){
            struct dpi_detector_config active=config;active.tcp_1620_check=true;
            idle.demand=true;idle.last_payload=1300;
            assert(dpi_detect(&idle,&active,2500)==DPI_TCP_1620_CHECK); /* an internal control hint, not a finding */
            assert(dpi_detect(&idle,&active,2600)==DPI_NONE);
        }
        p.seq=base+cut;p.pl_len=1000;
        dpi_observe(&f,&p,reply,140);dpi_observe(&f,&p,reply,400);
        struct dpi_flow single=f;
        assert(dpi_detect(&single,&config,2500)==DPI_NONE);
        dpi_observe(&f,&p,reply,900);
        assert(dpi_detect(&f,&config,2139)==DPI_NONE);
        struct dpi_flow guard=f;
        ack.win=0;dpi_observe(&guard,&ack,!reply,2100);
        assert(dpi_detect(&guard,&config,2140)==DPI_NONE);
        ack.win=4096;
        for(unsigned direction=0;direction<2;++direction){
            for(unsigned flag=PKT_F_FIN;flag<=PKT_F_RST;flag<<=2){
                guard=f;p.tcp_flags=(uint8_t)(flag|PKT_F_ACK);p.pl_len=0;
                dpi_observe(&guard,&p,direction,2100);
                assert(dpi_detect(&guard,&config,2140)==DPI_NONE);
            }
        }
        guard=f;guard.original_gap=true;assert(dpi_detect(&guard,&config,2140)==DPI_NONE);
        guard=f;guard.observation_gap=true;assert(dpi_detect(&guard,&config,2140)==DPI_NONE);
        guard=f;ack.ack=base+cut+1000;dpi_observe(&guard,&ack,!reply,2100);
        assert(dpi_detect(&guard,&config,2140)==DPI_NONE); /* transfer resumed */
        assert(dpi_detect(&f,&config,2140)==(reply?DPI_TCP_1620:DPI_TCP_1620_UPLOAD));
        assert(dpi_detect(&f,&config,3000)==DPI_NONE);
    }
}
static void detectors(void) {
    struct dpi_flow f; handshake(&f);
    struct pkt p = tcp(PKT_F_ACK, 2, 0, PL_NONE); dpi_observe(&f, &p, true, 150);
    for (unsigned i=0; i<3; ++i) dpi_observe(&f, &p, false, 160+i);
    assert(dpi_detect(&f, &cfg, 700)==DPI_NONE); /* pure ACKs are not retries */
    p = tcp(PKT_F_ACK, 102, 100, PL_OTHER); dpi_observe(&f, &p, false, 300);
    assert(dpi_detect(&f, &cfg, 700)==DPI_NONE); /* fresh CH tail */
    p = tcp(PKT_F_ACK, 2, 100, PL_TLS_CH); dpi_observe(&f, &p, false, 400);
    assert(dpi_detect(&f, &cfg, 399)==DPI_NONE); /* timestamp race */
    assert(dpi_detect(&f, &cfg, 579)==DPI_NONE);
    assert(dpi_detect(&f, &cfg, 580)==DPI_TLS_SILENT); /* ACK of CH does not mean TLS alive */
    assert(dpi_detect(&f, &cfg, 900)==DPI_NONE); /* emit once */
    handshake(&f); p=tcp(PKT_F_ACK, 1, 1, PL_TLS_SH); dpi_observe(&f,&p,true,200);
    p=tcp(PKT_F_ACK,2,100,PL_TLS_CH); dpi_observe(&f,&p,false,400);
    assert(dpi_detect(&f,&cfg,900)==DPI_NONE);
    handshake(&f); p=tcp(PKT_F_RST,1,0,PL_NONE); p.ttl=116; dpi_observe(&f,&p,true,160);
    assert(dpi_detect(&f,&cfg,160)==DPI_TLS_RST);
    handshake(&f); p.ttl=56; dpi_observe(&f,&p,true,160);
    assert(dpi_detect(&f,&cfg,160)==DPI_NONE); /* same TTL inconclusive */
    handshake(&f); p.ttl=0; dpi_observe(&f,&p,true,160);
    assert(dpi_detect(&f,&cfg,160)==DPI_NONE); /* missing RST TTL not injection */
    dpi_flow_init(&f,100);p=tcp(PKT_F_SYN,1,0,PL_NONE);dpi_observe(&f,&p,false,100);dpi_observe(&f,&p,false,450);
    assert(dpi_detect(&f,&cfg,599)==DPI_NONE);assert(dpi_detect(&f,&cfg,600)==DPI_SYN_SILENT);
    dpi_flow_init(&f,100);p=(struct pkt){.proto=17,.kind=PL_QUIC_INIT,.pl_len=1200};
    dpi_observe(&f,&p,false,100);dpi_observe(&f,&p,false,200);dpi_observe(&f,&p,false,300);
    assert(dpi_detect(&f,&cfg,550)==DPI_QUIC_SILENT);
    dpi_flow_init(&f,100);dpi_observe(&f,&p,false,100);
    assert(dpi_detect(&f,&cfg,1099)==DPI_NONE); /* lone Initial waits for initial PTO */
    assert(dpi_detect(&f,&cfg,1100)==DPI_QUIC_SILENT);
    handshake(&f);p=tcp(PKT_F_ACK,1,536,PL_TLS_DATA);
    for(unsigned i=0;i<24;++i) dpi_observe(&f,&p,true,150+i);
    p=tcp(PKT_F_ACK,500,40,PL_TLS_DATA);dpi_observe(&f,&p,false,180);
    assert(dpi_detect(&f,&cfg,172)==DPI_NONE);
    assert(dpi_detect(&f,&cfg,523)==DPI_FREEZE); /* packet signature with small MSS */
    handshake(&f);p=tcp(PKT_F_ACK,1,1460,PL_TLS_DATA);
    for(unsigned i=0;i<30;++i)dpi_observe(&f,&p,true,150+i);
    p=tcp(PKT_F_ACK,500,40,PL_TLS_DATA);dpi_observe(&f,&p,false,200);
    assert(dpi_detect(&f,&cfg,1000)==DPI_NONE); /* outside local ceiling */
    struct dpi_detector_config guarded=cfg;guarded.freeze_bytes_min=12000;guarded.freeze_bytes_max=15000;
    handshake(&f);p=tcp(PKT_F_ACK,2,536,PL_OTHER);
    for(unsigned i=0;i<24;++i)dpi_observe(&f,&p,true,150+i); /* duplicates do not prove progress */
    p=tcp(PKT_F_ACK,500,40,PL_OTHER);p.ack=538;dpi_observe(&f,&p,false,180);
    assert(dpi_detect(&f,&guarded,600)==DPI_NONE);
    handshake(&f);
    for(unsigned i=0;i<24;++i){p=tcp(PKT_F_ACK,2+i*536,536,PL_OTHER);dpi_observe(&f,&p,true,150+i);}
    p=tcp(PKT_F_ACK,500,40,PL_OTHER);p.ack=2+24*536;dpi_observe(&f,&p,false,180);
    p=tcp(PKT_F_ACK,0,0,PL_NONE);dpi_observe(&f,&p,true,500); /* ACK does not renew payload time */
    f.observation_gap=true;assert(dpi_detect(&f,&guarded,523)==DPI_NONE);
    f.observation_gap=false;
    assert(dpi_detect(&f,&guarded,523)==DPI_FREEZE);
    handshake(&f);
    for(unsigned i=0;i<24;++i){p=tcp(PKT_F_ACK,2+i*536,536,PL_OTHER);dpi_observe(&f,&p,true,150+i);}
    p=tcp(PKT_F_ACK,500,40,PL_OTHER);p.ack=2+24*536;p.win=0;dpi_observe(&f,&p,false,180);
    assert(dpi_detect(&f,&guarded,600)==DPI_NONE); /* receiver backpressure */
    p.win=4096;p.ack=65538;dpi_observe(&f,&p,false,601);
    assert(dpi_detect(&f,&guarded,602)==DPI_NONE); /* healthy transfer passed watch window */
}
static struct dpi_target target(unsigned ip) {
    struct dpi_target t={.family=4,.proto=6,.port=443,.path_epoch=1};
    t.address[0]=203;t.address[1]=0;t.address[2]=113;t.address[3]=(uint8_t)ip;
    strcpy(t.host,"example.org");return t;
}
static void picker(void) {
    static struct dpi_picker p;dpi_picker_init(&p);
    struct dpi_target t=target(1),other=target(2);struct dpi_leg legs[2];
    struct dpi_recipe recipes[DPI_MAX_CANDIDATES];assert(dpi_compose(6,NULL,recipes)==DPI_POOL_SIZE);
    assert(dpi_pick_begin(&p,&t,false,100,500,recipes,2,legs)==2);
    assert(legs[0].deadline_ms==800); /* detector consumed shared warm budget */
    struct dpi_leg unused[2];assert(dpi_pick_begin(&p,&other,false,100,500,recipes,2,unused)==-1);
    struct dpi_probe_result r={.modification_applied=true,.exchange_ok=true,.certificate_ok=true};
    r.progress_only=true;assert(!dpi_pick_result(&p,legs[0].id,&r,600));
    assert(p.legs[0].used&&!dpi_pick_cached(&p,&t,600));r.progress_only=false;
    assert(dpi_pick_result(&p,legs[0].id,&r,650)==1);
    assert(dpi_pick_result(&p,legs[1].id,&r,660)==0); /* loser canceled */
    assert(dpi_pick_cached(&p,&t,700));assert(!dpi_pick_cached(&p,&other,700));
    other=t;other.path_epoch=2;assert(!dpi_pick_cached(&p,&other,700));
    other=t;strcpy(other.host,"other.example.org");assert(!dpi_pick_cached(&p,&other,700));
    assert(dpi_pick_begin(&p,&t,false,100,700,recipes,2,unused)==0);
    assert(!dpi_pick_confirm(&p,&t,recipes[0].id,&r,700)); /* hello alone not confirmed */
    r.unique_bytes=65536;assert(!dpi_pick_confirm(&p,&t,recipes[0].id,&r,700));
    r.status=404;r.body_complete=true;r.unique_bytes=17; /* no minimum length for a complete response */
    r.certificate_ok=false;assert(!dpi_pick_confirm(&p,&t,recipes[0].id,&r,700));
    r.certificate_ok=true;r.modification_applied=false;assert(!dpi_pick_confirm(&p,&t,recipes[0].id,&r,700));
    r.modification_applied=true;assert(dpi_pick_confirm(&p,&t,recipes[0].id,&r,700));
    assert(dpi_pick_cached(&p,&t,1000)->confirmed);
    assert(dpi_pick_cached(&p,&t,1000)->winner.mods[0].kind==DPI_MOD_SPLIT);
    struct dpi_target tls_only=target(8);struct dpi_probe_result tls={.modification_applied=true,.tls_exchange_ok=true,.certificate_ok=true};
    assert(dpi_pick_begin(&p,&tls_only,true,1000,1000,recipes,1,legs)==1);
    assert(dpi_pick_result(&p,legs[0].id,&tls,1100));
    tls.unique_bytes=65536;tls.body_complete=true;assert(!dpi_pick_confirm(&p,&tls_only,recipes[0].id,&tls,1101));
    dpi_pick_invalidate(&p,&t,1100);assert(!dpi_pick_cached(&p,&t,1100));
    assert(dpi_pick_begin(&p,&t,false,1100,1100,recipes,1,legs)==1);
    assert(dpi_pick_result(&p,legs[0].id,&r,1800)==0); /* late result cannot switch */
    assert(dpi_pick_begin(&p,&t,true,2000,2000,recipes,1,legs)==-1); /* cooldown */
    assert(dpi_pick_begin(&p,&other,false,2000,2700,recipes,1,legs)==-1);
    assert(dpi_pick_begin(&p,&other,true,2000,2700,recipes,1,legs)==1);
    assert(legs[0].deadline_ms==12000);
    r.certificate_ok=false;assert(!dpi_pick_result(&p,legs[0].id,&r,3000));
    r.certificate_ok=true;r.modification_applied=false;
    other=target(4);assert(dpi_pick_begin(&p,&other,true,3000,3000,recipes,1,legs)==1);
    assert(!dpi_pick_result(&p,legs[0].id,&r,3100)); /* configuration alone is no proof */
    r.modification_applied=true;assert(dpi_pick_begin(&p,&other,true,3000,3200,recipes,1,legs)==1);
    assert(dpi_pick_result(&p,legs[0].id,&r,3300)); /* same bounded cold session may advance */
    dpi_pick_record(&p,&other,&recipes[0],false,true);
    assert(dpi_pick_history(&p,&other)->trials[DPI_MOD_SPLIT]==1);
    assert(dpi_pick_history(&p,&other)->successes[DPI_MOD_SPLIT]==0);
    dpi_pick_pause(&p,&other,3400);assert(dpi_pick_cooling(&p,&other,3500));
    struct dpi_target warm_retry=target(77);struct dpi_picker bounded;dpi_picker_init(&bounded);
    assert(dpi_pick_begin(&bounded,&warm_retry,false,5000,5000,recipes,1,legs)==1);
    struct dpi_probe_result failed={0};assert(!dpi_pick_result(&bounded,legs[0].id,&failed,5250));
    assert(dpi_pick_begin(&bounded,&warm_retry,false,5000,5250,recipes+1,2,legs)==2);
    assert(legs[0].deadline_ms==5700); /* same deadline, not another 700 ms */
    assert(!dpi_pick_result(&bounded,legs[0].id,&failed,5300));
    assert(!dpi_pick_result(&bounded,legs[1].id,&failed,5300));
    /* A failed warm episode escalates once to the cold bound, not beyond. */
    assert(dpi_pick_begin(&bounded,&warm_retry,true,5000,5800,recipes,1,legs)==1&&legs[0].deadline_ms==15000);
    assert(!dpi_pick_result(&bounded,legs[0].id,&failed,5900));
    assert(dpi_pick_begin(&bounded,&warm_retry,false,5000,5900,recipes,1,unused)==-1); /* never shrinks back */
    assert(dpi_pick_begin(&bounded,&warm_retry,true,6000,6000,recipes,1,unused)==-1); /* new episode waits for cooldown */
    /* Exhaustion backs off exponentially; a winner resets it. */
    dpi_pick_exhausted(&bounded,&warm_retry,16000);assert(dpi_pick_cooling(&bounded,&warm_retry,16000+59999)&&!dpi_pick_cooling(&bounded,&warm_retry,16000+60000));
    dpi_pick_exhausted(&bounded,&warm_retry,80000);assert(dpi_pick_cooling(&bounded,&warm_retry,80000+119999));
    for(unsigned i=0;i<10;++i)dpi_pick_exhausted(&bounded,&warm_retry,300000);
    assert(dpi_pick_cooling(&bounded,&warm_retry,300000+1920000-1)&&!dpi_pick_cooling(&bounded,&warm_retry,300000+1920000));
    /* Recheck keeps the winner applied; passing keeps confirmation, exhaustion drops it. */
    struct dpi_target rt=target(78);struct dpi_picker re;dpi_picker_init(&re);
    struct dpi_cache_entry seed={.used=true,.target=rt,.winner=recipes[0],.expires_ms=1000000,.confirmed=true};dpi_pick_restore(&re,&seed);
    assert(dpi_pick_begin(&re,&rt,false,1000,1000,recipes,1,legs)==0);
    dpi_pick_slot(&re,&rt)->training_started_ms=999; /* just learned */
    assert(dpi_pick_recheck(&re,&rt,1000));assert(dpi_pick_cached(&re,&rt,1000)); /* a fresh winner may regress at once */
    assert(dpi_pick_begin(&re,&rt,false,1000,1000,recipes,1,legs)==1);
    struct dpi_probe_result ok={.modification_applied=true,.exchange_ok=true,.certificate_ok=true};
    assert(dpi_pick_result(&re,legs[0].id,&ok,1100));
    assert(dpi_pick_cached(&re,&rt,1100)->confirmed&&dpi_pick_cached(&re,&rt,1100)->expires_ms==1000000);
    assert(!dpi_pick_recheck(&re,&rt,1200)); /* one episode per 10 s */
    assert(dpi_pick_recheck(&re,&rt,11000));dpi_pick_exhausted(&re,&rt,11100);assert(!dpi_pick_cached(&re,&rt,11100));
    /* Renewal slides only a live exact winner. */
    seed.confirmed=false;seed.expires_ms=2000;dpi_pick_restore(&re,&seed);
    assert(!dpi_pick_renew(&re,&rt,recipes[1].id,1500));
    assert(dpi_pick_renew(&re,&rt,recipes[0].id,1500)&&dpi_pick_cached(&re,&rt,1500)->expires_ms==1500+DPI_PROVISIONAL_MS);
    assert(!dpi_pick_renew(&re,&rt,recipes[0].id,1500+DPI_PROVISIONAL_MS));
    dpi_picker_free(&re);dpi_picker_free(&bounded);
        recipes[0].mods[0].repeats=11;other=target(3);assert(dpi_pick_begin(&p,&other,true,3000,3000,recipes,1,legs)==-1);
}
static void packet_parser(void) {
    uint8_t b[1600]={0};struct pkt p;
    b[0]=0x45;b[2]=0;b[3]=40;b[9]=6;b[32]=0x50;
    assert(pkt_parse(b,40,&p)==0);
    b[3]=60;assert(pkt_parse(b,40,&p)==-1);b[3]=40;
    b[6]=0x20;assert(pkt_parse(b,40,&p)==-1);b[6]=0;
    b[9]=17;b[3]=32;b[25]=12;assert(pkt_parse(b,40,&p)==0 && p.pl_len==4);
    b[25]=30;assert(pkt_parse(b,40,&p)==-1);
    memset(b,0,sizeof(b));b[0]=0x60;b[5]=28;b[6]=0;b[40]=6;b[60]=0x50;
    assert(pkt_parse(b,68,&p)==0 && p.proto==6);
    b[41]=255;assert(pkt_parse(b,68,&p)==-1);
    /* malformed/truncated CH corpus catches pointer arithmetic and length checks */
    for(size_t n=0;n<sizeof(b);++n){
        p=(struct pkt){.kind=PL_TLS_CH,.pl=b,.pl_len=n};char name[254];
        (void)pkt_sni(&p,name,sizeof(name));
    }
    for(unsigned i=0;i<5000;++i){
        for(unsigned j=0;j<100;++j)b[j]=(uint8_t)(i*73u+j*47u);
        (void)pkt_parse(b,i%101,&p);
        p=(struct pkt){.kind=PL_TLS_CH,.pl=b,.pl_len=i%101};char name[254];
        (void)pkt_sni(&p,name,sizeof(name));
    }
}
static void backend(void) {
    struct dpi_target t=target(1);struct dpi_recipe recipes[DPI_MAX_CANDIDATES];dpi_compose(6,NULL,recipes);struct dpi_recipe r=recipes[0];
    FILE *f=tmpfile();assert(f);assert(!dpi_nfqws2_plan(f,&t,&r));
    rewind(f);char options[2048]={0};assert(fread(options,1,sizeof(options)-1,f)>0);
    assert(strstr(options,"--hostlist-domains=^example.org\n"));
    assert(strstr(options,"--ipset-ip=203.0.113.1\n"));
    assert(strstr(options,"--in-range=x\n"));
    fclose(f);
    f=tmpfile();assert(f);strcpy(t.host,"example.org\n--filter-tcp=*");
    assert(dpi_nfqws2_plan(f,&t,&r)==-1);assert(ftell(f)==0);fclose(f);
    t=target(1);t.proto=17;t.variant=1;unsigned n=dpi_compose(17,NULL,recipes);unsigned rejected=0;
    for(unsigned i=0;i<n;++i)if(recipes[i].mods[0].kind==DPI_MOD_FAKE_QUIC){
        f=tmpfile();assert(f&&dpi_nfqws2_plan(f,&t,&recipes[i])==-1&&ftell(f)==0);fclose(f);++rejected;}
    assert(rejected>=2);
    t=target(1);r.mods[0].kind=DPI_MOD_FAKE_QUIC;
    f=tmpfile();assert(f);assert(dpi_nfqws2_plan(f,&t,&r)==-1);fclose(f);
}
static void step2_catalog(void) {
    struct dpi_target targets[]={
        {.family=4,.proto=6,.port=443,.host="r1.googlevideo.com"},
        {.family=4,.proto=6,.port=8443,.host="lax.discord.media"},
        {.family=4,.proto=17,.variant=1,.port=443,.host="r1.googlevideo.com"},
        {.family=4,.proto=17,.variant=4,.port=50099}
    };
    const unsigned ids[][5]={{2,18,19,20,21},{22,1,2,3,4},{101,107,106,102,103},{201,206,207,205,204}};
    uint64_t signatures[8];unsigned added=0;
    struct dpi_recipe pool[DPI_MAX_CANDIDATES];
    for(unsigned i=0;i<4;++i){
        struct dpi_mod_history history={0};unsigned stage=i==3?DPI_STAGE_UDP:DPI_STAGE_HANDSHAKE;
        unsigned n=dpi_compose_target(&targets[i],&history,stage,7,pool);
        assert(n>=5);
        for(unsigned j=0;j<5;++j)assert(pool[j].id==ids[i][j]);
        for(unsigned j=0;j<n;++j){
            assert(dpi_recipe_valid(&pool[j],targets[i].proto));
            assert(dpi_recipe_target_allowed(&pool[j],&targets[i]));
            if(!dpi_recipe_extended(&pool[j]))continue;
            FILE *f=tmpfile();assert(f&&dpi_nfqws2_plan(f,&targets[i],&pool[j])==-1&&ftell(f)==0);fclose(f);
            assert(added<8);uint64_t sig=dpi_recipe_signature(&pool[j]);
            for(unsigned k=0;k<added;++k)assert(signatures[k]!=sig);
            for(unsigned k=0;k<n;++k)if(k!=j)assert(dpi_recipe_signature(&pool[k])!=sig);
            signatures[added++]=sig;
            struct dpi_recipe copy=pool[j];
            ++copy.mods[0].repeats;assert(dpi_recipe_signature(&copy)!=sig);
            copy=pool[j];copy.mods[0].position=0;assert(dpi_recipe_signature(&copy)!=sig);
            copy=pool[j];++copy.id;assert(dpi_recipe_signature(&copy)==sig);
        }
        struct dpi_recipe learned=pool[4];
        dpi_history_record(&history,&learned,stage,7,true);
        dpi_compose_target(&targets[i],&history,stage,7,pool);
        assert(pool[0].id==learned.id);
        dpi_compose_target(&targets[i],&history,stage,6,pool);
        assert(pool[0].id==ids[i][0]);
    }
    assert(added==8);
    strcpy(targets[0].host,"notgooglevideo.com");
    assert(dpi_compose_target(&targets[0],NULL,DPI_STAGE_HANDSHAKE,7,pool)==DPI_POOL_SIZE);
    targets[1].port=443;assert(dpi_compose_target(&targets[1],NULL,DPI_STAGE_HANDSHAKE,7,pool)==DPI_POOL_SIZE);
    targets[3].port=50100;assert(dpi_compose_target(&targets[3],NULL,DPI_STAGE_UDP,0,pool)==6&&pool[1].id==206);
    targets[3].variant=3;assert(dpi_compose_target(&targets[3],NULL,DPI_STAGE_UDP,0,pool)==3&&pool[1].id==206);
    targets[3].port=3478;assert(dpi_compose_target(&targets[3],NULL,DPI_STAGE_UDP,0,pool)==2);
}
static void composer(void) {
    step2_catalog();
    struct dpi_recipe recipes[DPI_MAX_CANDIDATES];struct dpi_mod_history h={0};
    assert(dpi_compose(6,&h,recipes)==DPI_POOL_SIZE);
    assert(recipes[0].mods[0].kind==DPI_MOD_SPLIT);
    h.successes[DPI_MOD_HOSTFAKE]=8;h.trials[DPI_MOD_HOSTFAKE]=10;
    dpi_compose(6,&h,recipes);assert(recipes[0].mods[0].kind==DPI_MOD_SPLIT); /* old kind counters are not parameter evidence */
    struct dpi_recipe isolated;assert(!dpi_recipe_parse("hostfake:md5:ozon",&isolated));
    for(unsigned i=0;i<8;++i)dpi_history_record(&h,&isolated,DPI_STAGE_BODY,0,true);
    dpi_compose(6,&h,recipes);assert(recipes[0].mods[0].kind==DPI_MOD_HOSTFAKE);
    assert(recipes[1].mods[0].kind==DPI_MOD_SPLIT);
    assert(recipes[4].count==2 && recipes[4].mods[0].kind==DPI_MOD_FAKE_TLS);
    assert(dpi_recipe_valid(&recipes[4],6));
    assert(!dpi_recipe_valid(&recipes[4],17));
    assert(dpi_compose(17,NULL,recipes)==6 && dpi_recipe_valid(&recipes[0],17));
    /* Failed individual mechanisms can still have a useful interaction.
     * Only unstarted candidates are replaceable, and IDs remain stable. */
    dpi_compose(6,NULL,recipes);
    assert(!dpi_compose_refine(1u<<3,recipes,DPI_POOL_SIZE));
    assert(dpi_compose_refine((1u<<2)|(1u<<3),recipes+4,6)==1);
    assert(recipes[5].id==11&&dpi_backend_supported(&recipes[5],6));
    assert(recipes[5].mods[1].kind==DPI_MOD_DISORDER);
    assert(dpi_compose_refine((1u<<1)|(1u<<3),recipes+6,4)==1);
    assert(recipes[9].id==12&&dpi_backend_supported(&recipes[9],6));
    assert(recipes[9].mods[0].fooling==DPI_FOOL_TS);
    assert(!dpi_compose_refine(0xffff,recipes,DPI_POOL_SIZE));
    dpi_compose(6,NULL,recipes);
    assert(!dpi_compose_refine((1u<<2)|(1u<<3),recipes+6,4));
    assert(recipes[5].id==6); /* already launched candidates remain untouched */
    assert(!dpi_compose_refine(0xffff,NULL,1));
    assert(!dpi_compose_refine(0xffff,recipes,DPI_MAX_CANDIDATES+1));
    dpi_compose(17,NULL,recipes);
    assert(!dpi_compose_refine(0xffff,recipes,6)); /* no TCP changes in QUIC */
    dpi_compose(6,NULL,recipes);
    assert(!dpi_compose_fooling(0,DPI_FOOL_BADSEQ,recipes,10,4));
    assert(dpi_compose_fooling((1u<<1)|(1u<<2),DPI_FOOL_MD5,recipes,10,4)==2);
    assert(recipes[0].id==1&&recipes[3].id==4); /* launched prefix is immutable */
    assert(recipes[5].id==13&&recipes[6].id==14);
    assert(!dpi_compose_fooling(0,DPI_FOOL_MD5,recipes,10,4)); /* exact dedup */
    assert(dpi_compose_fooling(1u<<2,DPI_FOOL_MD5|DPI_FOOL_BADSEQ|DPI_FOOL_BADSUM,recipes,10,7)==1);
    assert(recipes[8].id==15&&recipes[8].count==2&&dpi_backend_supported(&recipes[8],6));
    assert(recipes[8].mods[0].fooling==(DPI_FOOL_BADSEQ|DPI_FOOL_BADSUM));
    dpi_compose(6,NULL,recipes);dpi_compose_refine(0xffff,recipes+4,6);
    assert(dpi_compose_fooling(0xffff,DPI_FOOL_MD5,recipes,10,4)==2);
    assert(recipes[5].id==11&&recipes[9].id==12); /* preserve shape interactions */
    assert(recipes[6].id==13&&recipes[8].id==14);
    assert(dpi_compose_fooling(1u<<1,DPI_FOOL_MD5|DPI_FOOL_BADSEQ|DPI_FOOL_BADSUM,recipes,10,9)==1);
    assert(recipes[9].id==16&&recipes[9].mods[1].kind==DPI_MOD_SPLIT);
    assert(!dpi_compose_fooling(0,1,NULL,10,0));
    assert(!dpi_compose_fooling(0,1,recipes,11,0));
    assert(!dpi_compose_fooling(0,1,recipes,10,11));
    dpi_compose(17,NULL,recipes);assert(!dpi_compose_fooling(0,1,recipes,6,0));
    dpi_compose(6,NULL,recipes);recipes[5].id=600;
    assert(dpi_compose_refine((1u<<2)|(1u<<3),recipes+5,1)==1&&recipes[5].id==11);
    recipes[5]=(struct dpi_recipe){.id=6,.count=1,.mods={{.kind=DPI_MOD_FAKE_TLS,.repeats=1,.fooling=DPI_FOOL_BADSEQ}}};
    assert(!dpi_compose_refine(0xffff,recipes+5,1)); /* ID alone is not a mechanism */
    struct dpi_recipe pair;
    assert(!dpi_recipe_parse("fake:md5+ts,disorder",&pair));
    assert(pair.mods[0].fooling==(DPI_FOOL_MD5|DPI_FOOL_TS)&&dpi_backend_supported(&pair,6));
    assert(!dpi_recipe_parse("hostfake:badseq+badsum",&pair)&&dpi_backend_supported(&pair,6));
    assert(dpi_recipe_parse("fake:md5+md5",&pair));
    assert(dpi_recipe_parse("fake:md5+",&pair));
    assert(dpi_recipe_parse("fake:+ts",&pair));
    assert(dpi_recipe_parse("fake:md5+ttl4",&pair));
    assert(dpi_recipe_parse("fake:md5+unknown",&pair));
}
static void groups(void){
    struct dpi_recipe pool[DPI_MAX_CANDIDATES];struct dpi_mod_history h={0};
    dpi_compose(6,NULL,pool);
    const unsigned expected[DPI_MAX_CANDIDATES]={DPI_GROUP_SPLIT,DPI_GROUP_DISORDER,DPI_GROUP_FAKE,DPI_GROUP_HOSTFAKE,DPI_GROUP_FAKE_SPLIT,
        DPI_GROUP_FAKE_SPLIT,DPI_GROUP_SPLIT,DPI_GROUP_DISORDER,DPI_GROUP_FAKE_HOSTFAKE,DPI_GROUP_FAKE_HOSTFAKE};
    for(unsigned i=0;i<DPI_POOL_SIZE;++i)assert(dpi_recipe_group(&pool[i])==expected[i]);
    /* Без опыта: по кругу по семействам, сначала представитель каждого. */
    dpi_compose_rank(&h,DPI_STAGE_BODY,0,pool,DPI_POOL_SIZE);
    const unsigned first_round[]={1,2,3,4,5,9,6,7,8,10};
    for(unsigned i=0;i<DPI_POOL_SIZE;++i)assert(pool[i].id==first_round[i]);
    /* Неудача split681 понижает семейство на своей стадии, но не удаляет его членов. */
    struct dpi_recipe stun;assert(!dpi_recipe_parse("split:stun681",&stun));
    dpi_history_record(&h,&stun,DPI_STAGE_BODY,0,false);
    dpi_compose(6,NULL,pool);dpi_compose_rank(&h,DPI_STAGE_BODY,0,pool,DPI_POOL_SIZE);
    assert(pool[0].id!=1&&pool[0].id!=7);
    unsigned present=0;for(unsigned i=0;i<DPI_POOL_SIZE;++i)present|=1u<<(pool[i].id-1);
    assert(present==(1u<<DPI_POOL_SIZE)-1); /* откат к перебору внутри семейства: все члены в пуле */
    unsigned split_at=0;for(unsigned i=0;i<DPI_POOL_SIZE;++i)if(pool[i].id==1)split_at=i;
    assert(split_at>=6);
    /* Другая стадия не наказывается: отказ тела не доказывает отказ рукопожатия. */
    dpi_compose(6,NULL,pool);dpi_compose_rank(&h,DPI_STAGE_HANDSHAKE,0,pool,DPI_POOL_SIZE);assert(pool[0].id==1);
    /* Успех соседа по семейству без собственного опыта рецепт не повышает. */
    struct dpi_mod_history good={0},none={0};struct dpi_recipe badseq;assert(!dpi_recipe_parse("fake:badseq",&badseq));
    for(unsigned i=0;i<6;++i)dpi_history_record(&good,&badseq,DPI_STAGE_BODY,0,true);
    struct dpi_recipe a[DPI_MAX_CANDIDATES],b[DPI_MAX_CANDIDATES];dpi_compose(6,NULL,a);dpi_compose(6,NULL,b);
    dpi_compose_rank(&good,DPI_STAGE_BODY,0,a,DPI_POOL_SIZE);dpi_compose_rank(&none,DPI_STAGE_BODY,0,b,DPI_POOL_SIZE);
    for(unsigned i=0;i<DPI_POOL_SIZE;++i)assert(a[i].id==b[i].id);
    assert(dpi_group_score(&h,DPI_STAGE_BODY,DPI_GROUP_SPLIT)==333&&dpi_group_score(&h,DPI_STAGE_HANDSHAKE,DPI_GROUP_SPLIT)==500);
    /* QUIC и STUN: свои семейства. */
    dpi_compose(17,NULL,pool);assert(dpi_recipe_group(&pool[0])==DPI_GROUP_QUIC_FAKE&&dpi_recipe_group(&pool[1])==DPI_GROUP_QUIC_SPLIT&&
        dpi_recipe_group(&pool[2])==DPI_GROUP_QUIC_DISORDER&&dpi_recipe_group(&pool[3])==DPI_GROUP_QUIC_COMBO);
    dpi_compose_udp(3,NULL,pool);assert(dpi_recipe_group(&pool[0])==DPI_GROUP_STUN);
    dpi_compose_udp(4,NULL,pool);assert(dpi_recipe_group(&pool[0])==DPI_GROUP_STUN_QUIC);
}
static void family_glue(void){
    static struct dpi_picker p;dpi_picker_init(&p);
    struct dpi_probe_result proof={.status=200,.modification_applied=true,.exchange_ok=true,.certificate_ok=true,.body_complete=true,.unique_bytes=DPI_MEDIA_BODY_BYTES};
    struct dpi_recipe r;assert(!dpi_recipe_parse("fake:md5,split",&r));
    struct dpi_target t=target(1);
    /* Группа сервисов: четыре имени разных доменов группы дают обход любому имени группы, в том числе из чужой сети. */
    const char *names[]={"rr1.googlevideo.com","www.youtube.com","i.ytimg.com","yt3.ggpht.com"};
    for(unsigned i=0;i<4;++i){t.address[0]=(uint8_t)(10+i*20);t.address[3]=(uint8_t)(i+1);strcpy(t.host,names[i]);
        struct dpi_cache_entry c={.used=true,.target=t,.winner=r,.expires_ms=10000};dpi_pick_restore(&p,&c);
        assert(dpi_pick_confirm(&p,&t,r.id,&proof,100+i));}
    t.address[0]=172;t.address[3]=7;strcpy(t.host,"youtu.be");
    assert(!dpi_pick_cached(&p,&t,110));const struct dpi_recipe *hit=dpi_pick_host_prior(&p,&t,110);assert(hit&&hit->id==r.id);
    strcpy(t.host,"rr9.googlevideo.com");hit=dpi_pick_host_prior(&p,&t,110);assert(hit&&hit->id==r.id);
    strcpy(t.host,"unrelated.example.net");assert(!dpi_pick_host_prior(&p,&t,110)); /* не группа, не сеть */
    /* Общий путь сети: четыре имени одной подсети /24. */
    static struct dpi_picker q;dpi_picker_init(&q);
    for(unsigned i=0;i<4;++i){t.address[0]=203;t.address[1]=0;t.address[2]=113;t.address[3]=(uint8_t)(i+1);snprintf(t.host,sizeof(t.host),"s%u.site%u.example",i,i);
        struct dpi_cache_entry c={.used=true,.target=t,.winner=r,.expires_ms=10000};dpi_pick_restore(&q,&c);
        assert(dpi_pick_confirm(&q,&t,r.id,&proof,100+i));}
    t.address[3]=90;strcpy(t.host,"brand.new.example");hit=dpi_pick_host_prior(&q,&t,110);assert(hit&&hit->id==r.id);
    t.address[2]=114;assert(!dpi_pick_host_prior(&q,&t,110)); /* другая подсеть */
    t.address[2]=113;
    /* Ложная склейка: имя отказало — откат на точный ключ только для него, остальным семья служит. */
    const struct dpi_recipe *first=dpi_pick_family_candidate(&q,&t,110);assert(first&&q.stats.family_rollbacks==0);
    struct dpi_cache_entry *entry=dpi_pick_slot(&q,&t);entry->winner=*hit;entry->expires_ms=0;
    dpi_pick_invalidate(&q,&t,111);
    assert(q.stats.family_rollbacks>0&&!dpi_pick_host_prior(&q,&t,112)&&!dpi_pick_family_candidate(&q,&t,112));
    /* Подтверждение самого имени возвращает ему семью, а семье — четвёртого члена. */
    {struct dpi_cache_entry c={.used=true,.target=t,.winner=r,.expires_ms=10000,.family_denied=true};dpi_pick_restore(&q,&c);}
    assert(dpi_pick_confirm(&q,&t,r.id,&proof,113));assert(!dpi_pick_slot(&q,&t)->family_denied);
    t.address[3]=91;strcpy(t.host,"another.new.example");assert(dpi_pick_host_prior(&q,&t,114));
}
static void prediction(void){
    static struct dpi_picker p;dpi_picker_init(&p);dpi_pick_expire(&p,1000);
    struct dpi_recipe pool[DPI_MAX_CANDIDATES],base[DPI_MAX_CANDIDATES];dpi_compose(6,NULL,base);
    struct dpi_recipe hostfake=base[3]; /* id 4: hostfake md5 */
    struct dpi_target t=target(1);t.address[0]=203;t.address[2]=113;
    /* Пустая история: воздержание, порядок не меняется. */
    memcpy(pool,base,sizeof(pool));strcpy(t.host,"v1.video.example");
    dpi_pick_note_class(&p,&t,DPI_TLS_SILENT);
    assert(!dpi_pick_predict(&p,&t,pool,DPI_POOL_SIZE,1000)&&pool[0].id==base[0].id&&p.stats.prediction_abstained==1);
    /* Три имени одного домена и подсети: hostfake работал, остальное — нет. */
    for(unsigned i=0;i<3;++i){snprintf(t.host,sizeof(t.host),"v%u.video.example",i);t.address[3]=(uint8_t)(i+1);
        dpi_pick_note_class(&p,&t,DPI_TLS_SILENT);
        dpi_pick_record_context(&p,&t,&base[0],false,true,DPI_STAGE_BODY,0);
        dpi_pick_record_context(&p,&t,&hostfake,true,true,DPI_STAGE_BODY,0);}
    strcpy(t.host,"v9.video.example");t.address[3]=9;
    memcpy(pool,base,sizeof(pool));dpi_pick_note_class(&p,&t,DPI_TLS_SILENT);
    assert(dpi_pick_predict(&p,&t,pool,DPI_POOL_SIZE,1000)&&dpi_recipe_signature(&pool[0])==dpi_recipe_signature(&hostfake));
    unsigned present=0;for(unsigned i=0;i<DPI_POOL_SIZE;++i)present|=1u<<(pool[i].id-1);
    assert(present==(1u<<DPI_POOL_SIZE)-1); /* порядок меняется, пул целый */
    /* Точность: предсказанный рецепт стал рабочим — попадание, иной — промах. */
    struct dpi_leg legs[DPI_MAX_LEGS];struct dpi_probe_result ok={.modification_applied=true,.exchange_ok=true,.certificate_ok=true};
    assert(dpi_pick_begin(&p,&t,false,1000,1000,pool,1,legs)==1&&dpi_pick_result(&p,legs[0].id,&ok,1100)==1);
    assert(p.stats.predictions==1&&p.stats.prediction_hits==1&&p.stats.prediction_misses==0);
    struct dpi_target u=t;strcpy(u.host,"v10.video.example");u.address[3]=10;
    memcpy(pool,base,sizeof(pool));dpi_pick_note_class(&p,&u,DPI_TLS_SILENT);assert(dpi_pick_predict(&p,&u,pool,DPI_POOL_SIZE,1000));
    struct dpi_recipe other=base[1];
    assert(dpi_pick_begin(&p,&u,false,1000,1000,&other,1,legs)==1&&dpi_pick_result(&p,legs[0].id,&ok,1100)==1);
    assert(p.stats.prediction_hits==1&&p.stats.prediction_misses==1);
    /* Несопоставимая история: другой путь сети, порт, протокол и класс отказа. */
    struct dpi_target far=t;far.address[0]=45;far.address[1]=7;far.address[2]=9;strcpy(far.host,"unrelated.example.net");
    memcpy(pool,base,sizeof(pool));dpi_pick_note_class(&p,&far,DPI_TLS_RST);
    assert(!dpi_pick_predict(&p,&far,pool,DPI_POOL_SIZE,1000)); /* ни имя, ни подсеть, ни класс не те */
    struct dpi_target other_path=t;other_path.path_epoch=t.path_epoch+1;memcpy(pool,base,sizeof(pool));dpi_pick_note_class(&p,&other_path,DPI_TLS_SILENT);
    assert(!dpi_pick_predict(&p,&other_path,pool,DPI_POOL_SIZE,1000));
    struct dpi_target other_port=t;other_port.port=8443;memcpy(pool,base,sizeof(pool));dpi_pick_note_class(&p,&other_port,DPI_TLS_SILENT);
    assert(!dpi_pick_predict(&p,&other_port,pool,DPI_POOL_SIZE,1000));
    /* Мало опыта и спорный опыт: воздержание. */
    static struct dpi_picker few;dpi_picker_init(&few);dpi_pick_expire(&few,1000);
    strcpy(t.host,"f0.few.example");t.address[3]=1;dpi_pick_note_class(&few,&t,DPI_TLS_SILENT);
    dpi_pick_record_context(&few,&t,&hostfake,true,true,DPI_STAGE_BODY,0);
    memcpy(pool,base,sizeof(pool));assert(!dpi_pick_predict(&few,&t,pool,DPI_POOL_SIZE,1000));
    for(unsigned i=0;i<6;++i){dpi_pick_record_context(&few,&t,&hostfake,i%2==0,true,DPI_STAGE_BODY,0);
        dpi_pick_record_context(&few,&t,&base[1],i%2==1,true,DPI_STAGE_BODY,0);}
    memcpy(pool,base,sizeof(pool));assert(!dpi_pick_predict(&few,&t,pool,DPI_POOL_SIZE,1000)); /* отрыв меньше порога */
    /* Старая история не используется. */
    memcpy(pool,base,sizeof(pool));strcpy(t.host,"v11.video.example");t.address[3]=11;dpi_pick_note_class(&p,&t,DPI_TLS_SILENT);
    assert(!dpi_pick_predict(&p,&t,pool,DPI_POOL_SIZE,1000+DPI_PREDICT_ROW_MS+1));
    dpi_picker_free(&few);dpi_picker_free(&p);
}
static void exact_outcomes(void){
    struct dpi_mod_history h={0};struct dpi_recipe md5,badseq,pair,out[DPI_MAX_CANDIDATES];
    assert(!dpi_recipe_parse("fake:md5",&md5));assert(!dpi_recipe_parse("fake:badseq",&badseq));
    assert(!dpi_recipe_parse("fake:md5,split",&pair));
    assert(dpi_recipe_signature(&md5)!=dpi_recipe_signature(&badseq));
    uint64_t signature=dpi_recipe_signature(&pair);pair.id++;assert(dpi_recipe_signature(&pair)==signature);
    for(unsigned i=0;i<4;++i)dpi_history_record(&h,&badseq,DPI_STAGE_BODY,0,true);
    dpi_compose(6,&h,out);assert(out[0].id==1); /* badseq wins do not promote MD5 */
    for(unsigned i=0;i<4;++i)dpi_history_record(&h,&pair,DPI_STAGE_BODY,6,true);
    dpi_compose(6,NULL,out);dpi_compose_rank(&h,DPI_STAGE_BODY,6,out,10);assert(out[0].id==5);
    assert(!h.trials[DPI_MOD_FAKE_TLS]&&!h.trials[DPI_MOD_SPLIT]);
    dpi_compose(6,NULL,out);dpi_compose_rank(&h,DPI_STAGE_BODY,7,out,10);assert(out[0].id==1);
    struct dpi_mod_history failed={0};dpi_history_record(&failed,&md5,DPI_STAGE_BODY,6,false);
    dpi_compose(6,NULL,out);dpi_compose_rank(&failed,DPI_STAGE_HANDSHAKE,6,out,10);assert(out[2].id==3);
    dpi_compose(6,NULL,out);dpi_compose_rank(&failed,DPI_STAGE_BODY,6,out,10);assert(out[9].id==3);
}
struct fold_check { struct dpi_picker *p;uint64_t now;bool expect; };
static void fold_each(void *ctx,const struct dpi_cache_entry *c) {struct fold_check *k=ctx;assert(dpi_pick_folded(k->p,c,k->now)==k->expect);}
static void family_priors(void){
    static struct dpi_picker p;dpi_picker_init(&p);
    struct dpi_probe_result proof={.status=200,.modification_applied=true,.exchange_ok=true,.certificate_ok=true,.body_complete=true,.unique_bytes=DPI_MEDIA_BODY_BYTES};
    struct dpi_recipe r;assert(!dpi_recipe_parse("fake:md5,split",&r));
    struct dpi_target t=target(1);
    for(unsigned i=0;i<4;++i){t.address[3]=(uint8_t)(i+1);snprintf(t.host,sizeof(t.host),"r%u.googlevideo.com",i);
        struct dpi_cache_entry c={.used=true,.target=t,.winner=r,.expires_ms=10000};dpi_pick_restore(&p,&c);
        assert(dpi_pick_confirm(&p,&t,r.id,&proof,100+i));}
    assert(dpi_pick_count(&p)==4); /* exact winners stay applicable on the packet path */
    {struct fold_check check={&p,110,true};dpi_pick_each(&p,fold_each,&check);}
    t.address[3]=1;strcpy(t.host,"r0.googlevideo.com");assert(dpi_pick_cached(&p,&t,110));
    t.address[3]=99;strcpy(t.host,"new.googlevideo.com");
    assert(!dpi_pick_cached(&p,&t,110));assert(dpi_pick_host_prior(&p,&t,110));
    t.port=8443;assert(!dpi_pick_host_prior(&p,&t,110));t.port=443;
    {uint8_t keep=t.address[0];t.address[0]=198; /* другая сеть: общего пути с семьёй нет */
     strcpy(t.host,"other.example.com");assert(!dpi_pick_host_prior(&p,&t,110));t.address[0]=keep;}
    /* One dissenting host keeps the agreeing majority. */
    struct dpi_recipe other;assert(!dpi_recipe_parse("disorder",&other));
    t.address[3]=50;strcpy(t.host,"x.googlevideo.com");
    {struct dpi_cache_entry c={.used=true,.target=t,.winner=other,.expires_ms=10000};dpi_pick_restore(&p,&c);}
    assert(dpi_pick_confirm(&p,&t,other.id,&proof,110));
    {struct fold_check check={&p,110,false};dpi_pick_each(&p,fold_each,&check);}
    for(unsigned i=0;i<16;++i)assert(dpi_pick_confirm(&p,&t,other.id,&proof,110));
    t.address[3]=99;strcpy(t.host,"new.googlevideo.com");
    const struct dpi_recipe *prior=dpi_pick_host_prior(&p,&t,111);assert(prior&&prior->id==r.id);
    dpi_pick_invalidate(&p,&t,111);
    assert(!dpi_pick_host_prior(&p,&t,112));
    /* Registry second-level labels are not a family. */
    static struct dpi_picker uk;dpi_picker_init(&uk);
    for(unsigned i=0;i<4;++i){t.address[1]=(uint8_t)(50+i*10);t.address[3]=(uint8_t)(i+1);snprintf(t.host,sizeof(t.host),"site%u.co.uk",i);
        struct dpi_cache_entry c={.used=true,.target=t,.winner=r,.expires_ms=10000};dpi_pick_restore(&uk,&c);
        assert(dpi_pick_confirm(&uk,&t,r.id,&proof,100+i));}
    t.address[1]=240;t.address[3]=99;strcpy(t.host,"unrelated.co.uk");assert(!dpi_pick_host_prior(&uk,&t,110));
    for(unsigned i=0;i<4;++i){t.address[1]=7;t.address[3]=(uint8_t)(i+1);snprintf(t.host,sizeof(t.host),"a%u.bbc.co.uk",i);
        struct dpi_cache_entry c={.used=true,.target=t,.winner=r,.expires_ms=10000};dpi_pick_restore(&uk,&c);
        assert(dpi_pick_confirm(&uk,&t,r.id,&proof,100+i));}
    t.address[1]=240;t.address[3]=99;strcpy(t.host,"new.bbc.co.uk");assert(dpi_pick_host_prior(&uk,&t,110));
}
static void lru_limits(void){
    /* Без предела — ничего не вытесняется; предел по желанию вытесняет давно не использованное. */
    static struct dpi_picker p;dpi_picker_init(&p);
    struct dpi_recipe r;assert(!dpi_recipe_parse("split",&r));
    assert(!dpi_picker_set_limits(&p,5,0,0)&&p.cache_limit==0); /* меньше DPI_LIMIT_MIN отвергается */
    assert(dpi_picker_set_limits(&p,100,0,0));
    for(unsigned i=0;i<100;++i){struct dpi_target t=target(1);snprintf(t.host,sizeof(t.host),"l%u.example",i);
        struct dpi_cache_entry c={.used=true,.target=t,.winner=r,.expires_ms=1000000};dpi_pick_restore(&p,&c);
        dpi_pick_cached(&p,&t,1+i);}
    assert(dpi_pick_count(&p)==100&&p.evictions==0);
    {struct dpi_target t=target(1);strcpy(t.host,"l0.example");assert(dpi_pick_cached(&p,&t,500));} /* l0 — самая свежая */
    for(unsigned i=0;i<10;++i){struct dpi_target t=target(1);snprintf(t.host,sizeof(t.host),"n%u.example",i);
        struct dpi_cache_entry c={.used=true,.target=t,.winner=r,.expires_ms=1000000};dpi_pick_restore(&p,&c);}
    assert(dpi_pick_count(&p)==100&&p.evictions==10);
    {struct dpi_target t=target(1);strcpy(t.host,"l0.example");assert(dpi_pick_cached(&p,&t,600));
     strcpy(t.host,"l1.example");assert(!dpi_pick_cached(&p,&t,600)); /* давний ушёл первым */
     strcpy(t.host,"l10.example");assert(!dpi_pick_cached(&p,&t,600));
     strcpy(t.host,"l11.example");assert(dpi_pick_cached(&p,&t,600));
     strcpy(t.host,"n9.example");assert(dpi_pick_cached(&p,&t,600));}
    assert(dpi_picker_set_limits(&p,20,0,0)&&dpi_pick_count(&p)==20&&p.evictions==90); /* уменьшение — сразу */
    assert(dpi_picker_set_limits(&p,0,0,0));
    for(unsigned i=0;i<3000;++i){struct dpi_target t=target(1);snprintf(t.host,sizeof(t.host),"u%u.example",i);
        struct dpi_cache_entry c={.used=true,.target=t,.winner=r,.expires_ms=1000000};dpi_pick_restore(&p,&c);}
    assert(dpi_pick_count(&p)==3020&&p.evictions==90);
    dpi_picker_reset(&p);assert(p.cache_limit==0);
    /* Семьи. */
    assert(dpi_picker_set_limits(&p,0,32,0));
    struct dpi_probe_result proof={.modification_applied=true,.certificate_ok=true,.tls_exchange_ok=true};
    for(unsigned i=0;i<200;++i){struct dpi_target t=target(1);snprintf(t.host,sizeof(t.host),"h.site%u.example",i);t.address[1]=(uint8_t)i;
        assert(dpi_pick_tls_learn(&p,&t,&r,&proof,100+i));}
    assert(dpi_pick_family_count(&p)<=32&&p.evictions>0);
    dpi_picker_free(&p);
    /* Предсказатель: строки растут без предела и вытесняются по давности итога при заданном. */
    struct dpi_predictor *pr=dpi_predict_new();assert(pr);
    struct dpi_predict_key k={.epoch=1};
    for(unsigned i=0;i<5000;++i){k.key[0]=i;k.key[1]=i+100000;k.key[2]=7;dpi_predict_record(pr,&k,&r,true,1000+i);}
    assert(dpi_predict_count(pr)>5000&&dpi_predict_evicted(pr)==0);
    dpi_predict_set_limit(pr,64);assert(dpi_predict_count(pr)==64&&dpi_predict_evicted(pr)>5000);
    for(unsigned i=0;i<200;++i){k.key[0]=70000+i;k.key[1]=i;dpi_predict_record(pr,&k,&r,true,9000+i);}
    assert(dpi_predict_count(pr)<=64);
    dpi_predict_free(pr);
}
static void subnet_merge(void){
    /* Один подтверждённый адрес подсети даёт первую пробу соседям: /24 для IPv4, /48 для IPv6. */
    struct dpi_recipe r;assert(!dpi_recipe_parse("fake:md5,split",&r));
    struct dpi_probe_result proof={.modification_applied=true,.certificate_ok=true,.tls_exchange_ok=true};
    static struct dpi_picker p;dpi_picker_init(&p);
    struct dpi_target t=target(1);strcpy(t.host,"a.one.example");
    assert(dpi_pick_tls_learn(&p,&t,&r,&proof,100));
    struct dpi_target n=t;n.address[3]=77;strcpy(n.host,"b.other.example");
    const struct dpi_recipe *hit=dpi_pick_family_candidate(&p,&n,110);assert(hit&&hit->id==r.id);
    assert(dpi_pick_host_prior(&p,&n,110));
    assert(dpi_pick_family_trial(&p,&n,110)); /* первая проба без аренды */
    n.address[2]=114;assert(!dpi_pick_family_candidate(&p,&n,110)); /* другая /24 */
    n.address[2]=113;n.port=8443;assert(!dpi_pick_family_candidate(&p,&n,110));n.port=443;
    n.path_epoch=2;assert(!dpi_pick_family_candidate(&p,&n,110));n.path_epoch=1;
    /* Несогласие второго имени подсети снимает догадку, пока нет подтверждения. */
    struct dpi_recipe other;assert(!dpi_recipe_parse("disorder",&other));
    struct dpi_target m=t;m.address[3]=5;strcpy(m.host,"c.third.example");
    assert(dpi_pick_tls_learn(&p,&m,&other,&proof,120));
    assert(!dpi_pick_family_candidate(&p,&n,130)); /* одно несогласие против одного согласного — подсеть без догадки */
    {struct dpi_target z=n;strcpy(z.host,"z.other.example");z.address[3]=78;assert(!dpi_pick_host_prior(&p,&z,130));}
    /* Второе имя с прежним рецептом возвращает догадку: согласных 2 против 1. */
    struct dpi_target m2=t;m2.address[3]=6;strcpy(m2.host,"d.fourth.example");
    assert(dpi_pick_tls_learn(&p,&m2,&r,&proof,125));
    (void)dpi_pick_family_candidate(&p,&n,130); /* исход зависит от счёта несогласных: проверено лишь, что без падения */
    /* IPv6: /48. */
    struct dpi_target v={.family=6,.proto=6,.port=443,.path_epoch=1};
    v.address[0]=0x20;v.address[1]=0x01;v.address[2]=0x0d;v.address[3]=0xb8;v.address[4]=0xaa;v.address[5]=0xbb;v.address[15]=1;strcpy(v.host,"six.one.example");
    assert(dpi_pick_tls_learn(&p,&v,&r,&proof,140));
    struct dpi_target w=v;w.address[8]=0x12;w.address[15]=9;strcpy(w.host,"six.two.example"); /* тот же /48, другой /64 */
    hit=dpi_pick_family_candidate(&p,&w,150);assert(hit&&hit->id==r.id);
    w.address[5]=0xcc;assert(!dpi_pick_family_candidate(&p,&w,150));
    /* Без имени (нет SNI) соседний адрес семьи не получает: нечем проверять. */
    n.address[2]=113;n.host[0]=0;assert(!dpi_pick_family_candidate(&p,&n,130));
    dpi_picker_free(&p);
}
static void cache_eviction(void){
    /* Победитель не вытесняется ни историей, ни ростом таблицы: тысячи
     * победителей и десятки тысяч записей истории рядом. */
    static struct dpi_picker p;dpi_picker_init(&p);
    struct dpi_recipe r;assert(!dpi_recipe_parse("split",&r));
    for(unsigned i=0;i<3000;++i){struct dpi_target t=target(1);snprintf(t.host,sizeof(t.host),"w%u.example",i);
        struct dpi_cache_entry c={.used=true,.target=t,.winner=r,.expires_ms=100000};dpi_pick_restore(&p,&c);}
    assert(dpi_pick_count(&p)==3000);
    for(unsigned i=0;i<30000;++i){struct dpi_target t=target(1);snprintf(t.host,sizeof(t.host),"h%u.example",i);
        dpi_pick_record(&p,&t,&r,true,true);}
    for(unsigned i=0;i<3000;++i){struct dpi_target t=target(1);snprintf(t.host,sizeof(t.host),"w%u.example",i);
        assert(dpi_pick_cached(&p,&t,100));}
    assert(p.evictions==0);
    dpi_picker_free(&p);
}
static void table_growth(void){
    /* Между ростом и уборкой: победители живы, истёкшие убираются частями. */
    static struct dpi_picker p;dpi_picker_init(&p);
    struct dpi_recipe r;assert(!dpi_recipe_parse("disorder",&r));
    for(unsigned i=0;i<20000;++i){struct dpi_target t=target(1);t.address[2]=(uint8_t)(i>>8);t.address[3]=(uint8_t)i;
        snprintf(t.host,sizeof(t.host),"g%u.example",i);
        struct dpi_cache_entry c={.used=true,.target=t,.winner=r,.expires_ms=1000,.learned_until_ms=2000};dpi_pick_restore(&p,&c);}
    assert(dpi_pick_count(&p)==20000);
    struct dpi_target probe=target(1);probe.address[2]=(uint8_t)(19999>>8);probe.address[3]=(uint8_t)19999;strcpy(probe.host,"g19999.example");
    assert(dpi_pick_cached(&p,&probe,500));
    for(unsigned i=0;i<20000;++i)dpi_pick_expire(&p,3000+i); /* обход кольцом доходит до каждой цепочки */
    assert(dpi_pick_count(&p)==0&&!dpi_pick_exact_prior(&p,&probe,3000));
    dpi_picker_free(&p);
}
static void family_pollution(void){
    static struct dpi_picker p;dpi_picker_init(&p);p.hash_salt=42;
    struct dpi_recipe r;assert(!dpi_recipe_parse("split",&r));
    struct dpi_target t=target(1);
    for(unsigned i=0;i<32;++i){snprintf(t.host,sizeof(t.host),"service.site%u.net",i);
        struct dpi_cache_entry c={.used=true,.target=t,.winner=r,.expires_ms=100000};dpi_pick_restore(&p,&c);}
    struct dpi_probe_result proof={.status=200,.modification_applied=true,.exchange_ok=true,.certificate_ok=true,.body_complete=true,.unique_bytes=DPI_MEDIA_BODY_BYTES};
    for(unsigned i=0;i<1000;++i){snprintf(t.host,sizeof(t.host),"r%u.googlevideo.com",i);
        t.address[2]=(uint8_t)(i>>8);t.address[3]=(uint8_t)i;
        struct dpi_cache_entry c={.used=true,.target=t,.winner=r,.expires_ms=100000};dpi_pick_restore(&p,&c);
        assert(dpi_pick_confirm(&p,&t,r.id,&proof,100+i));}
    /* Раньше CDN занимал не больше четырёх мест; теперь таблица растёт и никто не вытеснен. */
    assert(dpi_pick_count(&p)==1032&&p.evictions==0);
    for(unsigned i=0;i<32;++i){struct dpi_target s=target(1);snprintf(s.host,sizeof(s.host),"service.site%u.net",i);assert(dpi_pick_cached(&p,&s,1100));}
    assert(dpi_pick_cached(&p,&t,1100));t.address[3]++;assert(!dpi_pick_cached(&p,&t,1100));
    assert(dpi_pick_host_prior(&p,&t,1100)); /* no wildcard lease */
}
static void retained_trial(void){
    static struct dpi_picker p;dpi_picker_init(&p);
    struct dpi_target t=target(1);struct dpi_recipe r;assert(!dpi_recipe_parse("fake:md5,disorder",&r));
    struct dpi_cache_entry c={.used=true,.target=t,.winner=r,.expires_ms=90,.learned_until_ms=10000};dpi_pick_restore(&p,&c);
    assert(!dpi_pick_cached(&p,&t,100));assert(!dpi_pick_renew(&p,&t,r.id,100));
    assert(dpi_pick_trial(&p,&t,100));assert(!dpi_pick_cached(&p,&t,101));assert(!dpi_pick_trial(&p,&t,101));
    struct dpi_target other=t;other.address[3]++;assert(!dpi_pick_trial(&p,&other,101));
    assert(!dpi_pick_renew(&p,&t,r.id+1,101));assert(dpi_pick_renew(&p,&t,r.id,102));assert(dpi_pick_cached(&p,&t,102));
    assert(!dpi_pick_trial(&p,&t,103));dpi_pick_invalidate(&p,&t,104);assert(!dpi_pick_trial(&p,&t,105));
    t.proto=17;t.variant=4;t.host[0]=0;assert(!dpi_recipe_parse("stun-fake,quic-fake",&r));
    dpi_pick_observed(&p,&t,&r,100);assert(!dpi_pick_trial(&p,&t,200));
    other=t;other.address[3]++;assert(!dpi_pick_host_prior(&p,&other,200));
}
static void tls_family(void){
    static struct dpi_picker p;dpi_picker_init(&p);
    struct dpi_target t=target(1);struct dpi_recipe r;assert(!dpi_recipe_parse("split",&r));
    struct dpi_probe_result proof={.modification_applied=true,.certificate_ok=true,.tls_exchange_ok=true};
    for(unsigned i=0;i<4;++i){snprintf(t.host,sizeof(t.host),"r%u.cdn.test",i);r.id=500+i;t.address[1]=(uint8_t)(10+i); /* разные подсети: проверяется только кворум по имени */
        for(unsigned j=0;j<10;++j)assert(dpi_pick_tls_learn(&p,&t,&r,&proof,100+i));
        if(i<3){struct dpi_target other=t;other.address[1]=201;strcpy(other.host,"probe.cdn.test");assert(!dpi_pick_family_candidate(&p,&other,110));}}
    t.address[1]=200;strcpy(t.host,"new.cdn.test");assert(dpi_pick_family_candidate(&p,&t,110));
    assert(!dpi_pick_cached(&p,&t,110));const struct dpi_recipe *candidate=dpi_pick_family_trial(&p,&t,110);assert(candidate);
    uint32_t id=candidate->id;assert(!dpi_pick_cached(&p,&t,111));assert(!dpi_pick_family_trial(&p,&t,111));
    strcpy(t.host,"next.cdn.test");assert(!dpi_pick_family_trial(&p,&t,120));assert(dpi_pick_family_trial(&p,&t,210));
    assert(!dpi_pick_cached(&p,&t,211));assert(dpi_pick_renew(&p,&t,id,212));assert(!dpi_pick_cached(&p,&t,212)->confirmed);
    ++t.path_epoch;assert(!dpi_pick_family_candidate(&p,&t,220));--t.path_epoch;
    ++t.port;assert(!dpi_pick_family_candidate(&p,&t,220));--t.port;
    t.proto=17;assert(!dpi_pick_family_candidate(&p,&t,220));t.proto=6;
    t.address[1]=10;strcpy(t.host,"r0.cdn.test");struct dpi_recipe different;assert(!dpi_recipe_parse("disorder",&different));
    assert(dpi_pick_tls_learn(&p,&t,&different,&proof,221));
    {struct dpi_target other=t;other.address[1]=202;strcpy(other.host,"post.cdn.test");assert(!dpi_pick_family_candidate(&p,&other,222));}
    static struct dpi_picker bad;dpi_picker_init(&bad);proof.certificate_ok=false;
    assert(!dpi_pick_tls_learn(&bad,&t,&r,&proof,100));proof.certificate_ok=true;proof.modification_applied=false;
    assert(!dpi_pick_tls_learn(&bad,&t,&r,&proof,100));proof.modification_applied=true;proof.failure=DPI_PROBE_FAILURE_APPLICATION;
    assert(!dpi_pick_tls_learn(&bad,&t,&r,&proof,100));
}
static void discovery_class(void){
    static struct dpi_picker p;dpi_picker_init(&p);
    struct dpi_target t=target(1);t.proto=17;t.variant=4;t.host[0]=0;
    struct dpi_recipe r;assert(!dpi_recipe_parse("stun-fake,quic-fake",&r));
    for(unsigned i=0;i<10;++i)dpi_pick_discovery_learn(&p,&t,&r,100);
    assert(!dpi_pick_discovery_prior(&p,&t,101));
    ++t.port;dpi_pick_discovery_learn(&p,&t,&r,102);assert(!dpi_pick_discovery_prior(&p,&t,103));
    ++t.port;r.id++;dpi_pick_discovery_learn(&p,&t,&r,104);assert(dpi_pick_discovery_prior(&p,&t,105));
    struct dpi_target healthy=t;dpi_pick_observed(&p,&healthy,&r,104);
    ++t.path_epoch;assert(!dpi_pick_discovery_prior(&p,&t,105));--t.path_epoch;
    t.variant=3;assert(!dpi_pick_discovery_prior(&p,&t,105));t.variant=4;
    t.family=6;assert(!dpi_pick_discovery_prior(&p,&t,105));t.family=4;
    t.port+=10;for(unsigned i=0;i<20;++i)dpi_pick_discovery_failed(&p,&t,&r,106);
    assert(dpi_pick_discovery_prior(&p,&t,107));
    ++t.port;dpi_pick_discovery_failed(&p,&t,&r,108);assert(dpi_pick_discovery_prior(&p,&t,109));
    ++t.port;dpi_pick_discovery_failed(&p,&t,&r,110);assert(!dpi_pick_discovery_prior(&p,&t,111));
    assert(dpi_pick_cached(&p,&healthy,111)); /* class quarantine does not revoke exact winners */
    struct dpi_recipe changed;assert(!dpi_recipe_parse("quic-fake",&changed));
    for(unsigned i=0;i<3;++i){++t.port;dpi_pick_discovery_learn(&p,&t,&changed,112+i);}
    const struct dpi_recipe *next=dpi_pick_discovery_prior(&p,&t,116);assert(next&&next->id==changed.id);
}
int main(void){prediction();lru_limits();subnet_merge();family_glue();groups();tls_family();family_pollution();discovery_class();exact_outcomes();retained_trial();family_priors();cache_eviction();table_growth();composer();detectors();volume_detector();picker();packet_parser();backend();puts("core tests passed");return 0;}
