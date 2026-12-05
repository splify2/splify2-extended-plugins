#include "backend.h"
#include "state.h"
#include "udp.h"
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
    char path[] = "/tmp/recheck-state-test-XXXXXX";
    int fd = mkstemp(path);
    assert(fd >= 0);
    close(fd);
    assert(!dpi_state_save(path, &p, 200, 100000));
    assert(dpi_state_load(path, &q, 1, 300, 100100) == 1);
    assert(dpi_pick_cached(&q, &t, 400) && !dpi_pick_cached(&q, &t, 400)->confirmed);
    unlink(path);
}
int main(void) {
    requests();
    backend();
    persistence();
    puts("typed UDP correlation, NAT scope, opaque pass-through and bounded observed state passed");
}
