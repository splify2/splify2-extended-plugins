#include "quic_wire.h"
#include <string.h>
int dpi_quic_varint(const uint8_t *b, size_t n, uint64_t *value, size_t *width) {
    if (!n) return -1;
    size_t bytes = (size_t)1 << (b[0] >> 6);
    if (bytes > n) return -1;
    uint64_t v = b[0] & 63u;
    for (size_t i = 1; i < bytes; ++i)
        v = (v << 8) | b[i];
    *value = v;
    *width = bytes;
    return 0;
}
size_t dpi_quic_varint_write(uint8_t *b, size_t n, uint64_t v, unsigned width) {
    if (v >= (UINT64_C(1) << 62)) return 0;
    if (!width) width = v < 64 ? 1 : v < 16384 ? 2 : v < (UINT64_C(1) << 30) ? 4 : 8;
    if ((width != 1 && width != 2 && width != 4 && width != 8) || width > n ||
        v >= (UINT64_C(1) << (width * 8 - 2)))
        return 0;
    for (unsigned i = 0; i < width; ++i) {
        b[width - 1 - i] = (uint8_t)v;
        v >>= 8;
    }
    b[0] |= (uint8_t)((width == 1 ? 0 : width == 2 ? 1 : width == 4 ? 2 : 3) << 6);
    return width;
}
static int number(const uint8_t *b, size_t n, size_t *off, uint64_t *v) {
    size_t width;
    if (*off > n || dpi_quic_varint(b + *off, n - *off, v, &width)) return -1;
    *off += width;
    return 0;
}
int dpi_quic_header(const uint8_t *b, size_t n, struct dpi_quic_header *h) {
    memset(h, 0, sizeof(*h));
    if (!n || n > DPI_QUIC_PACKET_MAX) return -1;
    if (!(b[0] & 128)) {
        if (!(b[0] & 64)) return -1;
        h->type = DPI_QUIC_SHORT;
        h->packet_length = n;
        return 0;
    }
    if (n < 7) return -1;
    h->version = (uint32_t)b[1] << 24 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 8 | b[4];
    size_t off = 6;
    h->dcid_len = b[5];
    if (h->dcid_len > DPI_QUIC_CID_MAX || h->dcid_len > n - off) return -1;
    memcpy(h->dcid, b + off, h->dcid_len);
    off += h->dcid_len;
    if (off >= n) return -1;
    h->scid_len = b[off++];
    if (h->scid_len > DPI_QUIC_CID_MAX || h->scid_len > n - off) return -1;
    memcpy(h->scid, b + off, h->scid_len);
    off += h->scid_len;
    if (!h->version) {
        if ((n - off) % 4 || n == off) return -1;
        h->type = DPI_QUIC_VERSION_NEGOTIATION;
        h->packet_length = n;
        return 0;
    }
    if (!(b[0] & 64) || (h->version != DPI_QUIC_V1 && h->version != DPI_QUIC_V2)) return -1;
    unsigned type = (b[0] >> 4) & 3u;
    h->type = (enum dpi_quic_type)(h->version == DPI_QUIC_V1 ? type : (type + 3) % 4);
    if (h->type == DPI_QUIC_RETRY) {
        if (n - off < 16) return -1;
        h->token_offset = off;
        h->token_length = n - off - 16;
        h->packet_length = n;
        return 0;
    }
    if (h->type == DPI_QUIC_INITIAL) {
        uint64_t token;
        if (number(b, n, &off, &token) || token > n - off) return -1;
        h->token_offset = off;
        h->token_length = (size_t)token;
        off += (size_t)token;
    }
    uint64_t payload;
    h->length_offset = off;
    if (number(b, n, &off, &payload) || payload < 20 || payload > n - off) return -1;
    h->length_width = off - h->length_offset;
    h->pn_offset = off;
    h->packet_length = off + (size_t)payload;
    return 0;
}
int dpi_quic_frames(const uint8_t *b, size_t n, struct dpi_quic_crypto_span *spans, unsigned *count,
                    size_t *padding) {
    size_t off = 0;
    unsigned used = 0;
    *padding = 0;
    while (off < n) {
        size_t frame = off;
        uint64_t type;
        if (number(b, n, &off, &type)) return -1;
        if (!type) {
            *padding += off - frame;
            continue;
        }
        *padding = 0;
        if (type == 1) continue;
        if (type == 2 || type == 3) {
            uint64_t largest, delay, ranges, first;
            if (number(b, n, &off, &largest) || number(b, n, &off, &delay) ||
                number(b, n, &off, &ranges) || number(b, n, &off, &first) || ranges > 32 ||
                first > largest)
                return -1;
            uint64_t low = largest - first;
            for (uint64_t i = 0; i < ranges; ++i) {
                uint64_t gap, length;
                if (number(b, n, &off, &gap) || number(b, n, &off, &length) || low < 2 ||
                    gap > low - 2)
                    return -1;
                low -= gap + 2;
                if (length > low) return -1;
                low -= length;
            }
            if (type == 3)
                for (unsigned i = 0; i < 3; ++i) {
                    uint64_t ecn;
                    if (number(b, n, &off, &ecn)) return -1;
                }
            continue;
        }
        if (type != 6 || used == DPI_QUIC_CRYPTO_FRAMES) return -1;
        uint64_t offset, length;
        if (number(b, n, &off, &offset) || number(b, n, &off, &length) || length > n - off ||
            offset > 4096 || length > 4096 - offset)
            return -1;
        spans[used++] = (struct dpi_quic_crypto_span){.offset = offset,
                                                      .frame = frame,
                                                      .header = off - frame,
                                                      .data = off,
                                                      .length = (size_t)length};
        off += (size_t)length;
    }
    *count = used;
    return 0;
}
