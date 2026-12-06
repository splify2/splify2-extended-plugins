#define _GNU_SOURCE
#include "probe.h"
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
static uint64_t now_ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000 + (unsigned)t.tv_nsec / 1000000;
}
struct result {
    bool done, success;
    uint64_t started;
};
static void event(void *ctx, const struct dpi_leg *leg, const struct dpi_probe_result *r,
                  bool final, uint64_t now) {
    (void)leg;
    struct result *state = ctx;
    printf("{\"final\":%s,\"certificate_ok\":%s,\"tls_exchange_ok\":%s,\"body_ok\":%s,\"body_"
           "bytes\":%llu,\"failure\":%u,\"elapsed_ms\":%llu}\n",
           final ? "true" : "false", r->certificate_ok ? "true" : "false",
           r->tls_exchange_ok ? "true" : "false", r->exchange_ok ? "true" : "false",
           (unsigned long long)r->unique_bytes, r->failure,
           (unsigned long long)(now - state->started));
    fflush(stdout);
    if (final) {
        state->done = true;
        state->success = r->exchange_ok || (r->handshake_only && !r->failure);
    }
}
int main(int argc, char **argv) {
    if (argc < 4 || argc > 7) {
        fprintf(stderr, "usage: recheck-quic-probe HOST IP PORT [IFACE|-] [MARK] [CA]\n");
        return 2;
    }
    struct dpi_leg leg = {.id = 1, .target = {.proto = 17, .variant = 1, .path_epoch = 1}};
    if (strlen(argv[1]) >= sizeof(leg.target.host))
        return 2;
    strcpy(leg.target.host, argv[1]);
    leg.target.family = strchr(argv[2], ':') ? 6 : 4;
    if (inet_pton(leg.target.family == 4 ? AF_INET : AF_INET6, argv[2], leg.target.address) != 1)
        return 2;
    char *end;
    unsigned long port = strtoul(argv[3], &end, 10);
    if (*end || !port || port > 65535)
        return 2;
    leg.target.port = (uint16_t)port;
    uint32_t mark = 0;
    if (argc >= 6) {
        unsigned long value = strtoul(argv[5], &end, 0);
        if (*end || value > UINT32_MAX)
            return 2;
        mark = (uint32_t)value;
    }
    const char *interface = argc >= 5 && strcmp(argv[4], "-") ? argv[4] : NULL,
               *ca = argc >= 7 ? argv[6] : NULL;
    struct dpi_probes probes;
    if (dpi_probes_init(&probes, ca)) {
        fprintf(stderr, "TLS initialization failed\n");
        return 1;
    }
    struct result state = {.started = now_ms()};
    leg.deadline_ms = state.started + 4000;
    int index = dpi_probe_start(&probes, &leg, interface, mark);
    if (index < 0) {
        dpi_probes_close(&probes);
        fprintf(stderr, "QUIC probe unavailable\n");
        return 1;
    }
    while (!state.done) {
        struct dpi_probe *p = &probes.legs[index];
        struct pollfd fd = {.fd = p->fd, .events = p->events};
        int ret = poll(&fd, 1, dpi_probes_timeout(&probes, 20));
        if (ret < 0)
            break;
        dpi_probe_step(&probes, (unsigned)index, fd.revents, now_ms(), event, &state);
    }
    dpi_probes_close(&probes);
    return state.done && state.success ? 0 : 1;
}
