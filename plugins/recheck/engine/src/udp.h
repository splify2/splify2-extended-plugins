#ifndef RECHECK_UDP_H
#define RECHECK_UDP_H
#include "picker.h"
#include "pkt.h"
#include "table.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
enum dpi_udp_kind { DPI_UDP_UNKNOWN, DPI_UDP_STUN, DPI_UDP_DISCOVERY };
struct dpi_udp_message {
    enum dpi_udp_kind kind;
    bool request, success, error;
    uint8_t transaction[12];
    uint8_t transaction_length;
};
/* Only recognized request/reply envelopes. RTP/game/opaque UDP is unknown. */
int dpi_udp_message(const uint8_t *, size_t, struct dpi_udp_message *);
bool dpi_udp_correlate(const struct dpi_udp_message *, const struct dpi_udp_message *);
#define DPI_UDP_FLOWS 256u
struct dpi_udp_flow {
    bool used, replied, emitted;
    uint32_t generation;
    uint64_t owner, id, started, updated;
    struct dpi_target target;
    struct dpi_udp_message request;
};
struct dpi_udp_flows {
    struct dpi_tag_table table;
    struct dpi_udp_flow slots[DPI_UDP_FLOWS];
    uint32_t serial;
    uint64_t rejected, evicted;
};
struct dpi_udp_observation {
    struct dpi_udp_flow *flow;
    bool response, success;
};
int dpi_udp_observe(struct dpi_udp_flows *, uint64_t owner, uint64_t id, const struct pkt *,
                    bool reply, uint32_t epoch, uint64_t now, struct dpi_udp_observation *);
#endif
