#include "table.h"
static unsigned bucket(uint64_t h) {
    h ^= h >> 33;
    h *= UINT64_C(0xff51afd7ed558ccd);
    h ^= h >> 33;
    return (unsigned)h & (DPI_TAG_BUCKETS - 1);
}
uint64_t dpi_tag_hash(const void *data, unsigned n, uint64_t seed) {
    const uint8_t *b = data;
    uint64_t h = seed ^ UINT64_C(14695981039346656037);
    for (unsigned i = 0; i < n; ++i)
        h = (h ^ b[i]) * UINT64_C(1099511628211);
    return h;
}
bool dpi_tag_get(const struct dpi_tag_table *t, uint64_t tag, uint16_t *index,
                 uint32_t *generation) {
    unsigned start = bucket(tag) * DPI_TAG_WAYS;
    for (unsigned i = 0; i < DPI_TAG_WAYS; ++i) {
        const struct dpi_tag_slot *s = &t->slots[start + i];
        if (s->generation && s->tag == tag) {
            *index = s->index;
            *generation = s->generation;
            return true;
        }
    }
    return false;
}
void dpi_tag_put(struct dpi_tag_table *t, uint64_t tag, uint16_t index, uint32_t generation) {
    if (!generation)
        return;
    unsigned row = bucket(tag), start = row * DPI_TAG_WAYS, selected = start + t->next[row];
    for (unsigned i = 0; i < DPI_TAG_WAYS; ++i) {
        struct dpi_tag_slot *s = &t->slots[start + i];
        if (!s->generation || s->tag == tag) {
            selected = start + i;
            break;
        }
    }
    t->slots[selected] =
        (struct dpi_tag_slot){.tag = tag, .index = index, .generation = generation};
    t->next[row] = (uint8_t)((selected - start + 1) % DPI_TAG_WAYS);
}
