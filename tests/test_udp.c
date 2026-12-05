#include "backend.h"
#include "state.h"
#include "udp.h"
#include "../vendor/zapret2/dbank_seed.h"
#include "../vendor/zapret2/stun_seed.h"
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
static void put16(uint8_t *p, unsigned v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}
static void requests(void) {
    uint8_t request[20] = {0, 1, 0, 0, 0x21, 0x12, 0xa4, 0x42, 1,  2,
                           3, 4, 5, 6, 7,    8,    9,    10,   11, 12};
    uint8_t reply[32];
    memcpy(reply, request, 20);
    reply[0] = 1;
    put16(reply + 2, 12);
    put16(reply + 20, 0x20);
    put16(reply + 22, 8);
    reply[24] = 0;
    reply[25] = 1;
    memset(reply + 26, 0x42, 6);
    struct dpi_udp_message a, b;
    assert(dpi_udp_message(request, 20, &a) == 1 && a.request);
    assert(dpi_udp_message(reply, 32, &b) == 1 && b.success && dpi_udp_correlate(&a, &b));
    reply[8] ^= 1;
    assert(dpi_udp_message(reply, 32, &b) == 1 && !dpi_udp_correlate(&a, &b));
    reply[8] ^= 1;
    for (unsigned i = 0; i < 32; ++i)
        assert(dpi_udp_message(reply, i, &b) != 1);
    reply[25] = 3;
    assert(dpi_udp_message(reply, 32, &b) == -1);
    uint8_t discovery[74] = {0, 1, 0, 70, 1, 2, 3, 4};
    assert(dpi_udp_message(discovery, 74, &a) == 1 && a.request);
    put16(discovery + 72, 0x2d31); /* Observed Discord desktop request. */
    assert(dpi_udp_message(discovery, 74, &a) == 1 && a.request);
    discovery[71] = 1; /* The address field still must be unset. */
    assert(dpi_udp_message(discovery, 74, &b) == -1);
    discovery[71] = 0;
    discovery[1] = 2;
    strcpy((char *)discovery + 8, "203.0.113.8");
    put16(discovery + 72, 50000);
    assert(dpi_udp_message(discovery, 74, &b) == 1 && dpi_udp_correlate(&a, &b));
    discovery[4] ^= 1;
    assert(dpi_udp_message(discovery, 74, &b) == 1 && !dpi_udp_correlate(&a, &b));
    memset(discovery + 8, 'x', 64);
    assert(dpi_udp_message(discovery, 74, &b) == -1);
    uint8_t rtp[1200] = {0x80, 0x78};
    assert(!dpi_udp_message(rtp, sizeof(rtp), &a));
    static struct dpi_udp_flows flows;
    struct pkt packet = {.proto = 17, .family = 4, .dport = 3478, .pl = request, .pl_len = 20};
    packet.dst[0] = 203;
    packet.dst[3] = 1;
    struct dpi_udp_observation o;
    assert(dpi_udp_observe(&flows, 1, 20, &packet, false, 1, 100, &o));
    uint32_t generation = o.flow->generation;
    assert(dpi_udp_observe(&flows, 1, 20, &packet, false, 1, 150, &o) &&
           o.flow->generation == generation && o.flow->started == 100);
    memcpy(reply, request, 20);
    reply[0] = 1;
    put16(reply + 2, 12);
    reply[25] = 1;
    packet.pl = reply;
    packet.pl_len = 32;
    assert(!dpi_udp_observe(&flows, 2, 20, &packet, true, 1, 200, &o)); /* another NAT owner */
    assert(dpi_udp_observe(&flows, 1, 20, &packet, true, 1, 200, &o) && o.response && o.success);
}
static void backend(void) {
    uint8_t bytes[48] = {0x45};
    bytes[8] = 64;
    bytes[9] = 17;
    bytes[12] = 192;
    bytes[16] = 203;
    put16(bytes + 2, 48);
    put16(bytes + 20, 50000);
    put16(bytes + 22, 3478);
    put16(bytes + 24, 28);
    bytes[29] = 1;
    memcpy(bytes + 32, "\x21\x12\xa4\x42", 4);
    memset(bytes + 36, 0x5a, 12);
    assert(!dpi_packet_checksums(bytes, 48));
    struct dpi_recipe recipe;
    assert(!dpi_recipe_parse("stun-fake", &recipe));
    static struct dpi_batch batch;
    assert(dpi_backend_build(bytes, 48, &recipe, &batch) == 1 && batch.count == 1 &&
           !batch.drop_original);
    struct pkt p;
    assert(!pkt_parse(batch.packets[0].data, batch.packets[0].length, &p));
    struct dpi_udp_message fake;
    assert(dpi_udp_message(p.pl, p.pl_len, &fake) == 1 && fake.request &&
           memcmp(fake.transaction, bytes + 36, 12));
    bytes[28] = 0x80;
    assert(!dpi_backend_build(bytes, 48, &recipe, &batch)); /* opaque unchanged */
}
static void discovery_raw(void) {
    struct dpi_target t={.proto=17,.variant=4,.port=50099};
    struct dpi_recipe pool[DPI_MAX_CANDIDATES];
    assert(dpi_compose_target(&t,NULL,DPI_STAGE_UDP,0,pool)==7);
    assert(pool[1].id==206&&pool[2].id==207);
    struct dpi_recipe invalid=pool[0];invalid.mods[0].repeats=6;
    assert(!dpi_backend_supported(&invalid,17));
    invalid.mods[0].kind=DPI_MOD_FAKE_QUIC;assert(!dpi_backend_supported(&invalid,17));
    invalid=pool[2];invalid.count=2;invalid.mods[1]=pool[0].mods[0];
    assert(!dpi_backend_supported(&invalid,17));
    static struct dpi_batch batch;
    for(unsigned v=0;v<2;++v){
        uint8_t bytes[128]={0},original[128];size_t ip=v?40:20,off=ip+8,n=off+74;
        bytes[0]=v?0x60:0x45;bytes[v?6:9]=17;bytes[v?7:8]=64;
        bytes[v?23:12]=192;bytes[v?39:16]=203;
        put16(bytes+(v?4:2),(unsigned)(n-(v?40:0)));
        put16(bytes+ip,60000);put16(bytes+ip+2,t.port);put16(bytes+ip+4,82);
        bytes[off+1]=1;bytes[off+3]=70;bytes[off+7]=0x42;
        assert(!dpi_packet_checksums(bytes,n));memcpy(original,bytes,n);
        for(unsigned k=1;k<=2;++k){
            assert(dpi_backend_build(bytes,n,&pool[k],&batch)==1&&batch.count==6&&!batch.drop_original);
            assert(!memcmp(bytes,original,n));
            for(unsigned j=0;j<6;++j){
                struct dpi_generated *g=&batch.packets[j];struct pkt p;
                assert(!pkt_parse(g->data,g->length,&p));
                assert(p.family==(v?6:4)&&p.sport==60000&&p.dport==t.port);
                assert(p.pl_len==(k==1?100u:1250u));
                assert(!memcmp(p.pl,k==1?dpi_stun_seed:dpi_dbank_seed,p.pl_len));
                assert(g->length==batch.packets[0].length&&!memcmp(g->data,batch.packets[0].data,g->length));
                uint8_t check[1400];memcpy(check,g->data,g->length);
                assert(!dpi_packet_checksums(check,g->length)&&!memcmp(check,g->data,g->length));
            }
        }
        put16(bytes+ip+2,50100);
        assert(!dpi_backend_build(bytes,n,&pool[2],&batch)&&!batch.count);
        assert(dpi_backend_build(bytes,n,&pool[1],&batch)==1);
        put16(bytes+ip+2,3478);
        assert(!dpi_backend_build(bytes,n,&pool[1],&batch)&&!batch.count);
        put16(bytes+ip+2,t.port);bytes[off]=0x80;
        assert(!dpi_backend_build(bytes,n,&pool[1],&batch)&&!batch.count);
        assert(!dpi_backend_build(bytes,n,&pool[2],&batch)&&!batch.count);
        n=off+20;put16(bytes+(v?4:2),(unsigned)(n-(v?40:0)));put16(bytes+ip+4,28);
        memcpy(bytes+off,dpi_stun_seed,20);put16(bytes+off+2,0);
        assert(!dpi_backend_build(bytes,n,&pool[1],&batch)&&!batch.count); /* совпал TID */
        bytes[off+8]^=1;
        assert(dpi_backend_build(bytes,n,&pool[1],&batch)==1&&batch.count==6);
        assert(!dpi_backend_build(bytes,n,&pool[2],&batch)&&!batch.count); /* не discovery */
    }
}
static void persistence(void) {
    static struct dpi_picker p, q;
    dpi_picker_init(&p);
    dpi_picker_init(&q);
    struct dpi_target t = {.family = 4, .proto = 17, .variant = 3, .port = 3478, .path_epoch = 1};
    t.address[0] = 203;
    t.address[3] = 1;
    struct dpi_recipe r;
    assert(!dpi_recipe_parse("stun-fake", &r));
    dpi_pick_observed(&p, &t, &r, 100);
    assert(dpi_pick_cached(&p, &t, 200) && !dpi_pick_cached(&p, &t, 200)->confirmed);
    struct dpi_target other = t;
    other.variant = 4;
    assert(!dpi_pick_cached(&p, &other, 200));
    other.port=50099;
    struct dpi_recipe pool[DPI_MAX_CANDIDATES];
    assert(dpi_compose_target(&other,NULL,DPI_STAGE_UDP,0,pool)==7);
    for(unsigned i=1;i<=2;++i){
        other.address[3]=(uint8_t)(i+1);
        dpi_pick_observed(&p,&other,&pool[i],100);
    }
    char path[] = "/tmp/recheck-state-test-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    close(fd);
    assert(!dpi_state_save(path, &p, 200, 100000));
    assert(dpi_state_load(path, &q, 1, 300, 100100) == 3);
    assert(dpi_pick_cached(&q, &t, 400) && !dpi_pick_cached(&q, &t, 400)->confirmed);
    for(unsigned i=1;i<=2;++i){
        other.address[3]=(uint8_t)(i+1);
        const struct dpi_cache_entry *cached=dpi_pick_cached(&q,&other,400);
        assert(cached&&cached->winner.id==pool[i].id&&
               dpi_recipe_signature(&cached->winner)==dpi_recipe_signature(&pool[i]));
    }
    unlink(path);
}
int main(void) {
    requests();
    backend();
    discovery_raw();
    persistence();
    puts("typed UDP correlation, NAT scope, Discord STUN/dbank x6 and bounded observed state passed");
}
