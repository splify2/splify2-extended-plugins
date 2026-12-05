#ifndef RECHECK_H3_H
#define RECHECK_H3_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#define DPI_H3_HEADERS 16384u
#define DPI_H3_FIELDS 32768u
struct dpi_h3 {
    unsigned phase, var_have, var_need, status, frames;
    uint8_t var[8], headers[DPI_H3_HEADERS];
    size_t header_length;
    uint64_t type, left, body_bytes, content_length;
    bool final_headers, length_known, trailers;
};
/* QPACK capacity is zero: static/literal fields only, bounded Huffman decoder. */
int dpi_h3_qpack(const uint8_t *, size_t, unsigned *status, uint64_t *length, bool *known);
int dpi_h3_feed(struct dpi_h3 *, const uint8_t *, size_t);
bool dpi_h3_finished(const struct dpi_h3 *);
/* Ограниченный GET по пути оператора, без тела запроса. */
size_t dpi_h3_request(const char *host, uint16_t port, const char *path, uint8_t *, size_t);
#endif
