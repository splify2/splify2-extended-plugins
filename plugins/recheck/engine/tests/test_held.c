/* Run live's actual queue callback, replacing only I/O and the clock. */
#define main live_main
#define clock_gettime test_clock_gettime
#define dpi_raw_send test_raw_send
#define dpi_nfq_verdict test_verdict
#include "../src/live.c"
#undef dpi_nfq_verdict
#undef dpi_raw_send
#undef clock_gettime
#undef main
#include <assert.h>

enum { HELLO_BYTES=1900, TAIL_BYTES=6, IP=20, TCP=32 };
static uint64_t clock_ms;
static uint32_t first_seq;
static struct dpi_nfq_packet input[2];
static unsigned verdicts, sends, copies;
static uint8_t output[HELLO_BYTES+TAIL_BYTES], seen[sizeof(output)];
static uint8_t ip_datagram[DPI_BACKEND_PACKET];
static size_t ip_transport_bytes;
static bool netns_filter;

int test_clock_gettime(clockid_t clock,struct timespec *t) {
    assert(clock==CLOCK_MONOTONIC);
    *t=(struct timespec){.tv_sec=(time_t)(clock_ms/1000),
        .tv_nsec=(long)(clock_ms%1000)*1000000};
    return 0;
}
static unsigned get16(const uint8_t *p) {return (unsigned)p[0]<<8|p[1];}
static void put16(uint8_t *p,unsigned v) {p[0]=(uint8_t)(v>>8);p[1]=(uint8_t)v;}
static void put32(uint8_t *p,uint32_t v) {put16(p,v>>16);put16(p+2,v&65535u);}

/* A byte that was already received is not overwritten by a retransmission. */
static void receive(const uint8_t *frame,size_t length) {
    struct pkt p;
    assert(!pkt_parse(frame,length,&p));
    if(netns_filter&&length>300&&length>IP+TCP&&frame[IP+TCP]==22)return;
    if(p.ttl<=8||p.tcp_options&PKT_TCP_MD5)return;
    if((p.tcp_options&PKT_TCP_TIMESTAMP)&&
       (int32_t)(((uint32_t)get16(frame+IP+24)<<16|get16(frame+IP+26))-50000u)<0)return;
    uint8_t checked[DPI_BACKEND_PACKET];memcpy(checked,frame,length);
    assert(!dpi_packet_checksums(checked,length));
    if(memcmp(checked+IP+16,frame+IP+16,2))return;
    for(size_t i=0;i<p.pl_len;++i){
        uint32_t off=p.seq-first_seq+(uint32_t)i;
        if(off>=UINT32_C(0x80000000))continue; /* before RCV.NXT */
        assert(off<sizeof(output));
        if(!seen[off])output[off]=p.pl[i];
        ++seen[off];++copies;
    }
}
int test_raw_send(struct dpi_raw *raw,const struct dpi_batch *batch,uint32_t mark) {
    (void)raw;assert(mark==0);
    ++sends;
    for(unsigned i=0;i<batch->count;++i){
        const struct dpi_generated *p=&batch->packets[i];
        unsigned frag=get16(p->data+6)&0x3fffu;
        if(!frag){receive(p->data,p->length);continue;}
        size_t off=(frag&0x1fffu)*8u,bytes=p->length-IP;
        assert(off==ip_transport_bytes&&off+bytes<=sizeof(ip_datagram)-IP);
        if(!off)memcpy(ip_datagram,p->data,IP);
        else assert(get16(ip_datagram+4)==get16(p->data+4));
        memcpy(ip_datagram+IP+off,p->data+IP,bytes);ip_transport_bytes+=bytes;
        if(!(frag&0x2000)){
            put16(ip_datagram+6,0);put16(ip_datagram+2,(unsigned)(IP+ip_transport_bytes));
            receive(ip_datagram,IP+ip_transport_bytes);ip_transport_bytes=0;
        }
    }
    assert(!ip_transport_bytes);
    return 0;
}
int test_verdict(struct dpi_nfqueue *queue,uint32_t id,unsigned verdict) {
    (void)queue;assert(id==1||id==2);
    unsigned bit=1u<<(id-1);
    assert(!(verdicts&bit));verdicts|=bit;
    if(verdict==NF_ACCEPT)receive(input[id-1].payload,input[id-1].length);
    else assert(verdict==NF_DROP);
    return 0;
}

static void client_hello(uint8_t *tls,const char *host) {
    memset(tls,0,HELLO_BYTES);
    tls[0]=22;tls[1]=tls[2]=3;put16(tls+3,HELLO_BYTES-5);
    put32(tls+5,(1u<<24)|(HELLO_BYTES-9));tls[9]=tls[10]=3;
    put16(tls+44,2);put16(tls+46,0xc02f);tls[48]=1; /* cipher, null compression */
    put16(tls+50,HELLO_BYTES-52);
    size_t n=strlen(host);
    put16(tls+54,(unsigned)n+5);put16(tls+56,(unsigned)n+3);
    put16(tls+59,(unsigned)n);memcpy(tls+61,host,n);
    put16(tls+61+n,21);put16(tls+63+n,HELLO_BYTES-65-(unsigned)n); /* padding */
}
static size_t segment(uint8_t *frame,const uint8_t *bytes,size_t n,uint32_t seq,uint16_t port) {
    const size_t prefix=IP+TCP;
    memset(frame,0,prefix);
    frame[0]=0x45;put16(frame+2,(unsigned)(prefix+n));frame[8]=64;frame[9]=6;
    frame[12]=192;frame[13]=0;frame[14]=2;frame[15]=1;
    frame[16]=192;frame[17]=0;frame[18]=2;frame[19]=2;
    put16(frame+IP,50000);put16(frame+IP+2,port);put32(frame+IP+4,seq);put32(frame+IP+8,100);
    frame[IP+12]=0x80;frame[IP+13]=0x18;put16(frame+IP+14,4096);
    frame[IP+20]=frame[IP+21]=1;frame[IP+22]=8;frame[IP+23]=10;
    put32(frame+IP+24,50000);put32(frame+IP+28,60000);
    memcpy(frame+prefix,bytes,n);
    assert(!dpi_packet_checksums(frame,prefix+n));
    return prefix+n;
}
static void submit(struct live *l,unsigned i) {
    int verdict=queued(l,&input[i]);
    if(verdict!=DPI_NFQ_DEFER)assert(!test_verdict(&l->queue,input[i].id,(unsigned)verdict));
}
static void fragmented(struct live *l,const struct dpi_target *t,const struct dpi_recipe *r,
                       size_t boundary,bool tail,bool delayed,bool prefix) {
    uint8_t stream[sizeof(output)],frames[2][DPI_BACKEND_PACKET];
    client_hello(stream,t->host);
    memcpy(stream+HELLO_BYTES,"\x14\x03\x03\x00\x01\x01",TAIL_BYTES);
    size_t length=HELLO_BYTES+(tail?TAIL_BYTES:0);
    first_seq=UINT32_MAX-40;verdicts=sends=copies=0;
    memset(seen,0,sizeof(seen));
    clock_ms+=100;
    input[0]=(struct dpi_nfq_packet){.id=1,.flow_id=clock_ms,.tracked=true,.payload=frames[0],
        .length=segment(frames[0],stream,boundary,first_seq,t->port)};
    input[1]=(struct dpi_nfq_packet){.id=2,.flow_id=clock_ms,.tracked=true,.payload=frames[1],
        .length=segment(frames[1],stream+boundary,length-boundary,first_seq+(uint32_t)boundary,t->port)};
    dpi_picker_reset(&l->picker);
    dpi_pick_restore(&l->picker,&(struct dpi_cache_entry){.used=true,.target=*t,.winner=*r,
        .expires_ms=clock_ms-1,.learned_until_ms=clock_ms+10000});
    uint64_t modified=l->modified,first_ms=clock_ms;
    submit(l,0);
    if(prefix){
        /* There may be no second arrival until the first verdict (OUTPUT).
         * The raw batch and DROP must already be complete, not only prepared. */
        assert(verdicts==1&&sends==1&&copies==boundary);
        assert(!memcmp(output,stream,boundary));
        assert(dpi_pick_slot(&l->picker,t)->trial_started_ms==first_ms);
        struct held_hello *free_slot;
        assert(!find_held_tcp(l,input[0].flow_id,&free_slot));
    }else assert(!verdicts&&!sends&&!dpi_pick_slot(&l->picker,t)->trial_started_ms);
    clock_ms+=delayed?21:3;
    if(delayed){
        held_tcp_expire(l,clock_ms);
        assert(verdicts==1&&sends==(unsigned)prefix);
    }
    submit(l,1);
    assert(verdicts==3);
    assert(copies==length&&!memcmp(output,stream,length));
    for(size_t i=0;i<length;++i)assert(seen[i]==1);
    if(delayed&&!prefix){
        assert(!sends&&l->modified==modified&&!dpi_pick_slot(&l->picker,t)->trial_started_ms);
    }else{
        assert(sends==1&&l->modified==modified+1&&dpi_pick_slot(&l->picker,t)->trial_started_ms==(prefix?first_ms:clock_ms));
        applied_reply(l,input[0].flow_id,clock_ms+1);
        assert(dpi_pick_cached(&l->picker,t,clock_ms+1));
    }
}
static void check_recipe(struct live *l,const struct dpi_target *t,const struct dpi_recipe *r) {
    bool prefix=r->id==1||r->id==2;
    netns_filter=prefix;
    fragmented(l,t,r,300,false,false,prefix);
    fragmented(l,t,r,1360,true,false,prefix);
    netns_filter=false;
    fragmented(l,t,r,59,true,false,false);
}
/* Cold targets take the actual catalog winner, not a restored trial. */
static void fragmented_presets(void) {
    static struct live l={.learn=true};
    dpi_monitor_init(&l.monitor,42);dpi_picker_init(&l.picker);
    assert(!bg_init(&l.bg,NULL,NULL,6));l.bg.epoch=42;
    const struct dpi_target t={.host="fresh.test",.family=4,.proto=6,.port=443,.path_epoch=42,
        .address={192,0,2,2}};
    const struct {unsigned profile,id;bool prefix;} cases[]={{9,1,true},{1,5,false},{7,4,false}};
    uint8_t stream[sizeof(output)],frames[2][DPI_BACKEND_PACKET];
    client_hello(stream,t.host);
    memcpy(stream+HELLO_BYTES,"\x14\x03\x03\x00\x01\x01",TAIL_BYTES);
    for(unsigned i=0;i<sizeof(cases)/sizeof(*cases);++i){
        l.bg.lanes[0].result=(struct bg_result){.profile=cases[i].profile,.ok=1,.total=1,.at=i+1};
        unsigned group;
        const struct dpi_recipe *r=bg_default(&l.bg,&t,&group);
        assert(r&&group==0&&r->id==cases[i].id);
        for(unsigned blocked=0;blocked<2;++blocked){
            enum { BOUNDARY=1360 };
            const bool prefix=cases[i].prefix&&!blocked;
            netns_filter=prefix;
            dpi_picker_reset(&l.picker);
            first_seq=UINT32_MAX-40;verdicts=sends=copies=0;memset(seen,0,sizeof(seen));
            clock_ms+=70000;
            if(blocked){
                /* The ordinary retry interval has elapsed; reason 13 remains active. */
                dpi_pick_pause(&l.picker,&t,clock_ms-70000);
                dpi_pick_slot(&l.picker,&t)->evidence=(struct dpi_evidence){
                    .reason=DPI_R_TCP_1620,.until_ms=clock_ms+10000};
            }
            input[0]=(struct dpi_nfq_packet){.id=1,.flow_id=clock_ms,.tracked=true,.payload=frames[0],
                .length=segment(frames[0],stream,BOUNDARY,first_seq,t.port)};
            input[1]=(struct dpi_nfq_packet){.id=2,.flow_id=clock_ms,.tracked=true,.payload=frames[1],
                .length=segment(frames[1],stream+BOUNDARY,sizeof(stream)-BOUNDARY,first_seq+BOUNDARY,t.port)};
            unsigned slot=input[0].flow_id%128;
            uint64_t modified=l.modified;
            submit(&l,0);
            assert(verdicts==(unsigned)prefix&&sends==(unsigned)prefix&&copies==(prefix?BOUNDARY:0));
            assert((l.bg_flows[slot].until!=0)==prefix);
            clock_ms+=3;
            submit(&l,1);
            assert(verdicts==3&&sends==1-blocked&&l.modified==modified+1-blocked);
            assert(copies==sizeof(stream)&&!memcmp(output,stream,sizeof(stream)));
            for(size_t j=0;j<sizeof(stream);++j)assert(seen[j]==1);
            assert(!tcp_trials(&l,clock_ms)&&!dpi_pick_exact_prior(&l.picker,&t,clock_ms));
            if(blocked)assert(!l.bg_flows[slot].until);
            else{
                assert(l.bg_flows[slot].id==input[0].flow_id&&l.bg_flows[slot].until);
                preset_outcome(&l,input[0].flow_id,true,clock_ms);
                assert(!l.bg_flows[slot].until&&l.bg.lanes[0].observations==1);
            }
        }
    }
    bg_close(&l.bg);dpi_monitor_free(&l.monitor);dpi_picker_free(&l.picker);
    puts("live cold TCP presets: split prefix, fake+split and hostfake held, reason 13 skipped");
}
int main(void) {
    static struct live l={.learn=true};
    dpi_monitor_init(&l.monitor,42);dpi_picker_init(&l.picker);
    struct dpi_target video={.proto=6,.family=4,.port=443,.path_epoch=42,
        .address={192,0,2,2},.host="rr.googlevideo.com"};
    struct dpi_target discord=video;discord.port=8443;strcpy(discord.host,"lax.discord.media");
    struct dpi_recipe pool[DPI_MAX_CANDIDATES];
    unsigned n=dpi_compose_target(&video,NULL,DPI_STAGE_HANDSHAKE,7,pool);
    unsigned tested=0;
    for(unsigned i=0;i<n;++i){check_recipe(&l,&video,pool+i);tested|=1u<<pool[i].id;}
    n=dpi_compose_target(&discord,NULL,DPI_STAGE_HANDSHAKE,7,pool);
    assert(n&&pool[0].id==22);
    check_recipe(&l,&discord,pool);tested|=1u<<pool[0].id;
    const uint16_t shapes[]={0,1u<<1,1u<<2,(1u<<1)|(1u<<2)};
    for(unsigned i=0;i<sizeof(shapes)/sizeof(*shapes);++i){
        const uint8_t fooling[]={DPI_FOOL_MD5,DPI_FOOL_MD5|DPI_FOOL_BADSEQ|DPI_FOOL_BADSUM};
        for(unsigned j=0;j<sizeof(fooling)/sizeof(*fooling);++j){
            n=dpi_compose(6,NULL,pool);
            (void)dpi_compose_refine(shapes[i]|(1u<<3),pool,n);
            (void)dpi_compose_fooling(shapes[i],fooling[j],pool,n,0);
            for(unsigned k=0;k<n;++k)if(!(tested&(1u<<pool[k].id))){
                check_recipe(&l,&video,pool+k);tested|=1u<<pool[k].id;
            }
        }
    }
    assert(tested==((1u<<23)-2u)); /* every built-in TCP ID, 1–22 */
    const char *explicit_recipes[]={"ipfrag","fake:md5:ttl4","fake:md5+ts","fake:badseq,disorder"};
    for(unsigned i=0;i<sizeof(explicit_recipes)/sizeof(*explicit_recipes);++i){
        struct dpi_recipe r;assert(!dpi_recipe_parse(explicit_recipes[i],&r));check_recipe(&l,&video,&r);
    }
    netns_filter=false;
    n=dpi_compose(6,NULL,pool);assert(n>=4&&pool[3].id==4);
    l.trace_budget=4;
    fragmented(&l,&video,pool+3,300,false,true,false);
    netns_filter=true;
    fragmented(&l,&video,pool+1,300,true,true,true);
    netns_filter=false;
    fragmented(&l,&video,pool+1,59,true,true,false); /* no complete SNI: don't spend the trial */
    fragmented(&l,&video,pool+1,6,false,false,false); /* only first handshake byte in piece one */
    dpi_monitor_free(&l.monitor);dpi_picker_free(&l.picker);
    fragmented_presets();
    puts("live held TLS stream reassembly passed");return 0;
}
