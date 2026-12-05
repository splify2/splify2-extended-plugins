#include "monitor.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include <errno.h>
static void event(void *ctx, uint64_t id, const struct dpi_target *t, enum dpi_signal signal,
                  uint64_t started, uint64_t now) {
    (void)ctx;
    printf("flow=%" PRIu64 " signal=%s elapsed_ms=%" PRIu64 " host=%s port=%u\n",
           id, dpi_signal_name(signal), now - started, t->host, t->port);
}
static int hex(unsigned char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}
int main(void) {
    static struct dpi_monitor monitor;
    static char line[140000], encoded[131072];
    static uint8_t packet[65536];
    dpi_monitor_init(&monitor, 1);
    uint64_t last = 0, line_number = 0;
    while (fgets(line, sizeof(line), stdin)) {
        ++line_number;
        if (line[0] == '#' || line[0] == '\n') continue;
        uint64_t now, id; unsigned reply;
        char extra;
        if (sscanf(line, "tick %" SCNu64 " %c", &now, &extra) == 1) {
            if (now < last) goto invalid;
            dpi_monitor_tick(&monitor, now, event, NULL); last = now; continue;
        }
        if (sscanf(line, "%" SCNu64 " %" SCNu64 " %u %131071s %c", &now, &id, &reply, encoded, &extra) != 4 || reply > 1 || now < last) goto invalid;
        size_t length = strlen(encoded);
        if (length % 2 || length / 2 > sizeof(packet)) goto invalid;
        for (size_t i = 0; i < length; i += 2) {
            int hi = hex((unsigned char)encoded[i]), lo = hex((unsigned char)encoded[i + 1]);
            if (hi < 0 || lo < 0) goto invalid;
            packet[i / 2] = (uint8_t)(hi * 16 + lo);
        }
        if (dpi_monitor_packet(&monitor, id, reply, packet, length / 2, now, event, NULL)) goto invalid;
        last = now;
    }
    if (ferror(stdin)) { perror("replay"); return 1; }
    fprintf(stderr, "monitor_flows=%u refused=%" PRIu64 " slot_bytes=%zu\n",
            monitor.count, monitor.refused, sizeof(struct dpi_slot));
    return 0;
invalid:
    fprintf(stderr, "invalid replay line %" PRIu64 "\n", line_number); return 2;
}
