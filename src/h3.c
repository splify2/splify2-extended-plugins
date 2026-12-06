#include "h3.h"
#include "../vendor/rfc/huffman.h"
#include "quic_wire.h"
#include <stdio.h>
#include <string.h>
static int integer(const uint8_t *b, size_t n, size_t *off, unsigned prefix, uint64_t *v) {
    if (*off >= n || !prefix || prefix > 8)
        return -1;
    uint64_t limit = (1u << prefix) - 1, value = b[(*off)++] & limit;
    if (value != limit) {
        *v = value;
        return 0;
    }
    for (unsigned shift = 0; shift <= 56; shift += 7) {
        if (*off >= n)
            return -1;
        unsigned byte = b[(*off)++];
        uint64_t part = byte & 127u;
        if (part > (UINT64_MAX - value) >> shift)
            return -1;
        value += part << shift;
        if (!(byte & 128)) {
            *v = value;
            return 0;
        }
    }
    return -1;
}
static int decoded(const uint8_t *b, size_t n, bool huffman, char *out, size_t cap,
                   size_t *written) {
    size_t used = 0;
    unsigned node = 0, pending = 0;
    bool ones = true;
    for (size_t i = 0; i < n; ++i) {
        if (!huffman) {
            unsigned symbol = b[i];
            if (!symbol || symbol == 10 || symbol == 13 || used == cap)
                return -1;
            if (out)
                out[used] = (char)symbol;
            ++used;
            continue;
        }
        for (unsigned j = 0; j < 8; ++j) {
            unsigned bit = (b[i] >> (7 - j)) & 1;
            uint16_t next = dpi_huffman_tree[node][bit];
            ++pending;
            ones = ones && bit;
            if (next & 0x8000) {
                unsigned symbol = next & 0x7fff;
                if (symbol > 255 || !symbol || symbol == 10 || symbol == 13 || used == cap)
                    return -1;
                if (out)
                    out[used] = (char)symbol;
                ++used;
                node = 0;
                pending = 0;
                ones = true;
            } else
                node = next;
        }
    }
    if (huffman && pending && (pending > 7 || !ones))
        return -1;
    *written = used;
    return 0;
}
static int string(const uint8_t *b, size_t n, size_t *off, char *out, size_t cap, size_t *written) {
    if (*off >= n)
        return -1;
    bool huffman = (b[*off] & 128) != 0;
    uint64_t bytes;
    if (integer(b, n, off, 7, &bytes) || bytes > n - *off)
        return -1;
    if (decoded(b + *off, (size_t)bytes, huffman, out, cap, written))
        return -1;
    *off += (size_t)bytes;
    return 0;
}
static unsigned static_status(uint64_t index) {
    switch (index) {
    case 24:
        return 103;
    case 25:
        return 200;
    case 26:
        return 304;
    case 27:
        return 404;
    case 28:
        return 503;
    case 63:
        return 100;
    case 64:
        return 204;
    case 65:
        return 206;
    case 66:
        return 302;
    case 67:
        return 400;
    case 68:
        return 403;
    case 69:
        return 421;
    case 70:
        return 425;
    case 71:
        return 500;
    default:
        return 0;
    }
}
int dpi_h3_qpack(const uint8_t *b, size_t n, unsigned *status, uint64_t *length, bool *known) {
    if (n < 2 || n > DPI_H3_HEADERS || b[0] || b[1])
        return -1;
    size_t off = 2, total = 0;
    unsigned fields = 0, code = 0;
    bool have_length = false;
    uint64_t content = 0;
    while (off < n) {
        if (++fields > 128)
            return -1;
        uint8_t first = b[off];
        uint64_t index;
        unsigned kind = 0;
        char value[128];
        size_t bytes = 0;
        if (first & 128) {
            if (!(first & 64) || integer(b, n, &off, 6, &index) || index > 98)
                return -1;
            unsigned s = static_status(index);
            if (s) {
                if (code)
                    return -1;
                code = s;
            }
            if (index == 4) {
                if (have_length)
                    return -1;
                have_length = true;
                content = 0;
            }
            total += 64;
            continue;
        }
        if (first & 64) {
            if (!(first & 16) || integer(b, n, &off, 4, &index) || index > 98)
                return -1;
            kind = static_status(index) ? 1 : index == 4 ? 2 : 0;
        } else if ((first & 0xe0) == 0x20) {
            bool huffman = (first & 8) != 0;
            uint64_t size;
            char name[256];
            size_t used;
            if (integer(b, n, &off, 3, &size) || size > n - off ||
                decoded(b + off, (size_t)size, huffman, name, sizeof(name) - 1, &used))
                return -1;
            name[used] = 0;
            off += (size_t)size;
            total += used;
            for (size_t i = 0; i < used; ++i)
                if ((unsigned char)name[i] >= 128 || (name[i] >= 'A' && name[i] <= 'Z'))
                    return -1;
            if (!strcmp(name, ":status"))
                kind = 1;
            else if (!strcmp(name, "content-length"))
                kind = 2;
            else if (!strcmp(name, "transfer-encoding") || (name[0] == ':' && kind != 1))
                return -1;
        } else
            return -1; /* dynamic/post-base references cannot exist at capacity zero */
        if (string(b, n, &off, kind ? value : NULL, kind ? sizeof(value) - 1 : DPI_H3_FIELDS,
                   &bytes))
            return -1;
        total += bytes + 32;
        if (total > DPI_H3_FIELDS)
            return -1;
        if (kind == 1) {
            if (code || bytes != 3 || value[0] < '1' || value[0] > '5' || value[1] < '0' ||
                value[1] > '9' || value[2] < '0' || value[2] > '9')
                return -1;
            code = (unsigned)(value[0] - '0') * 100 + (unsigned)(value[1] - '0') * 10 +
                   (unsigned)(value[2] - '0');
        } else if (kind == 2) {
            if (have_length || !bytes)
                return -1;
            have_length = true;
            for (size_t i = 0; i < bytes; ++i) {
                if (value[i] < '0' || value[i] > '9' ||
                    content > (UINT64_MAX - (unsigned)(value[i] - '0')) / 10)
                    return -1;
                content = content * 10 + (unsigned)(value[i] - '0');
            }
        }
    }
    *status = code;
    *length = content;
    *known = have_length;
    return 0;
}
static int frame_end(struct dpi_h3 *h) {
    if (h->type == 1) {
        unsigned status;
        uint64_t length;
        bool known;
        if (dpi_h3_qpack(h->headers, h->header_length, &status, &length, &known))
            return -1;
        if (h->final_headers) {
            if (status || known)
                return -1;
            h->trailers = true;
        } else {
            if (!status || status == 101)
                return -1;
            h->status = status;
            if (status >= 200) {
                h->final_headers = true;
                if(status==204&&known)return -1;
                h->content_length = status==304?0:length;
                h->length_known = known||status==204||status==304;
            }
        }
    }
    h->phase = 0;
    h->var_have = 0;
    return 0;
}
int dpi_h3_feed(struct dpi_h3 *h, const uint8_t *b, size_t n) {
    size_t off = 0;
    while (off < n) {
        if (h->phase < 2) {
            if (!h->var_have)
                h->var_need = 1u << (b[off] >> 6);
            h->var[h->var_have++] = b[off++];
            if (h->var_have < h->var_need)
                continue;
            uint64_t value;
            size_t width;
            if (dpi_quic_varint(h->var, h->var_have, &value, &width))
                return -1;
            h->var_have = 0;
            if (!h->phase) {
                h->type = value;
                h->phase = 1;
                continue;
            }
            if (++h->frames > 128)
                return -1;
            h->left = value;
            h->header_length = 0;
            h->phase = 2;
            if (h->type == 1 && value > DPI_H3_HEADERS)
                return -1;
            if (h->type == 0 && (!h->final_headers || h->trailers))
                return -1;
            if (h->type == 2 || h->type == 3 || h->type == 4 || h->type == 5 || h->type == 7 ||
                h->type == 13)
                return -1;
            if (!h->left && frame_end(h))
                return -1;
            continue;
        }
        size_t bytes = n - off;
        if ((uint64_t)bytes > h->left)
            bytes = (size_t)h->left;
        if (h->type == 1) {
            memcpy(h->headers + h->header_length, b + off, bytes);
            h->header_length += bytes;
        } else if (h->type == 0) {
            if (bytes > UINT64_MAX - h->body_bytes)
                return -1;
            h->body_bytes += bytes;
            if (h->length_known && h->body_bytes > h->content_length)
                return -1;
        }
        off += bytes;
        h->left -= bytes;
        if (!h->left && frame_end(h))
            return -1;
    }
    return 0;
}
bool dpi_h3_finished(const struct dpi_h3 *h) {
    return h->final_headers && !h->phase && !h->var_have &&
           (!h->length_known || h->body_bytes == h->content_length);
}
static size_t prefix_write(uint8_t *b, size_t cap, uint8_t flag, unsigned prefix, uint64_t value) {
    if (!cap)
        return 0;
    uint64_t limit = (1u << prefix) - 1;
    size_t used = 1;
    b[0] = flag | (uint8_t)(value < limit ? value : limit);
    if (value < limit)
        return used;
    value -= limit;
    while (value >= 128) {
        if (used == cap)
            return 0;
        b[used++] = (uint8_t)value | 128;
        value >>= 7;
    }
    if (used == cap)
        return 0;
    b[used++] = (uint8_t)value;
    return used;
}
static int literal(uint8_t *b, size_t cap, size_t *off, unsigned index, const char *value) {
    size_t bytes = prefix_write(b + *off, cap - *off, 0x50, 4, index);
    if (!bytes)
        return -1;
    *off += bytes;
    size_t len = strlen(value);
    bytes = prefix_write(b + *off, cap - *off, 0, 7, len);
    if (!bytes)
        return -1;
    *off += bytes;
    if (len > cap - *off)
        return -1;
    memcpy(b + *off, value, len);
    *off += len;
    return 0;
}
size_t dpi_h3_request(const char *host, uint16_t port, const char *path, uint8_t *out, size_t cap) {
    char authority[272];
    size_t hostlen = strlen(host);
    if (!hostlen || hostlen > 253)
        return 0;
    for (size_t i = 0; i < hostlen; ++i)
        if (!((host[i] >= 'a' && host[i] <= 'z') || (host[i] >= '0' && host[i] <= '9') ||
              host[i] == '.' || host[i] == '-'))
            return 0;
    if (port == 443)
        snprintf(authority, sizeof(authority), "%s", host);
    else
        snprintf(authority, sizeof(authority), "%s:%u", host, port);
    uint8_t block[768] = {0, 0, 0xd1, 0xd7};
    size_t bytes = 4;
    if (!path || *path != '/' || strlen(path) > 255 || strpbrk(path, "?#"))
        return 0;
    for (const unsigned char *c = (const unsigned char *)path; *c; ++c)
        if (*c <= 32 || *c >= 127) return 0;
    if (!strcmp(path, "/")) block[bytes++] = 0xc1;
    else if (literal(block, sizeof(block), &bytes, 1, path)) return 0;
    if (literal(block, sizeof(block), &bytes, 0, authority) ||
        literal(block, sizeof(block), &bytes, 55, "bytes=0-65535") ||
        literal(block, sizeof(block), &bytes, 31, "identity") || cap < 2)
        return 0;
    out[0] = 1;
    size_t width = dpi_quic_varint_write(out + 1, cap - 1, bytes, 0);
    if (!width || bytes > cap - 1 - width)
        return 0;
    memcpy(out + 1 + width, block, bytes);
    return 1 + width + bytes;
}
