#ifndef RECHECK_TABLE_H
#define RECHECK_TABLE_H
#include <stdbool.h>
#include <stdint.h>
#define DPI_TAG_BUCKETS 128u
#define DPI_TAG_WAYS 4u
struct dpi_tag_slot {
    uint64_t tag;
    uint32_t generation;
    uint16_t index;
};
struct dpi_tag_table {
    struct dpi_tag_slot slots[DPI_TAG_BUCKETS * DPI_TAG_WAYS];
    uint8_t next[DPI_TAG_BUCKETS];
};
/* Four comparisons, fixed capacity, no allocator. Tags are accelerators:
 * the caller must verify generation and authoritative key bytes. */
bool dpi_tag_get(const struct dpi_tag_table *, uint64_t, uint16_t *, uint32_t *);
void dpi_tag_put(struct dpi_tag_table *, uint64_t, uint16_t, uint32_t);
uint64_t dpi_tag_hash(const void *, unsigned, uint64_t seed);
#endif
