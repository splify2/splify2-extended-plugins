#ifndef STEER_DPI_HELLO_H
#define STEER_DPI_HELLO_H
#include "pkt.h"
#include <stdbool.h>
#define DPI_HELLO_SLOTS 32u
#define DPI_HELLO_BYTES 4096u
/* Only eight in-progress ClientHellos, not a buffer for every flow. */
struct dpi_hello_slot {
    bool used;
    uint64_t id, updated;
    uint32_t seq;
    size_t length;
    uint8_t bytes[DPI_HELLO_BYTES];
};
struct dpi_hellos { struct dpi_hello_slot slots[DPI_HELLO_SLOTS]; };
struct dpi_hello_name {
    char host[254]; size_t cut, extension_cut;
    const uint8_t *record; size_t record_length; uint32_t sequence;
    bool continuation;
};
/* Contiguous prefix only. Gaps wait for retransmission; conflicting overlaps
 * invalidate the prefix. Cuts are relative to THIS segment, zero if absent. */
bool dpi_hello_feed(struct dpi_hellos *,uint64_t,const struct pkt *,uint64_t,struct dpi_hello_name *);
#endif
