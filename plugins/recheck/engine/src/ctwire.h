#ifndef RECHECK_CTWIRE_H
#define RECHECK_CTWIRE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
struct dpi_ct_tuple {
    uint8_t family, proto, source[16], destination[16];
    uint16_t sport, dport;
};
struct dpi_ct_snapshot {
    bool complete, counters, complex, labels_present;
    uint8_t labels[16];
    uint16_t zone;
    uint32_t id, mark, status, timeout;
    uint64_t original_packets, original_bytes, reply_packets, reply_bytes;
    struct dpi_ct_tuple original, reply;
};
#define DPI_CT_MESSAGE 512u
struct dpi_ct_message {
    size_t length;
    _Alignas(8) uint8_t bytes[DPI_CT_MESSAGE];
};
/* 1=complete snapshot, 0=incomplete metadata, -1=malformed attributes. */
int dpi_ct_attributes(const void *, size_t, struct dpi_ct_snapshot *);
int dpi_ct_decode(const void *, size_t, uint32_t *sequence, struct dpi_ct_snapshot *);
/* Original tuple+zone, and ID for deletion: never subnet/table deletion. */
int dpi_ct_query(const struct dpi_ct_snapshot *, bool remove, uint32_t, struct dpi_ct_message *);
/* Recreate only a source-NAT UDP row. Reply must be inverted ORIGINAL;
 * the kernel applies NAT attrs and establishes the new reply tuple/flags. */
int dpi_ct_create(const struct dpi_ct_snapshot *, uint16_t external_port, uint32_t,
                  struct dpi_ct_message *);
bool dpi_ct_source_nat_only(const struct dpi_ct_snapshot *);
#endif
