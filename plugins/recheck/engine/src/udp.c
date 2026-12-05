#include "udp.h"
#include <arpa/inet.h>
#include <string.h>
static uint16_t be16(const uint8_t *b) { return (uint16_t)((unsigned)b[0] << 8 | b[1]); }
int dpi_udp_message(const uint8_t *b, size_t n, struct dpi_udp_message *m) {
    memset(m, 0, sizeof(*m));
    if (n >= 20 && n <= 4096 && !(b[0] & 0xc0) && !memcmp(b + 4, "\x21\x12\xa4\x42", 4)) {
        unsigned type = be16(b), length = be16(b + 2);
        if (length % 4 || length != n - 20 || (type != 1 && type != 0x101 && type != 0x111))
            return -1;
        bool mapped = false;
        size_t off = 20;
        while (off < n) {
            if (n - off < 4)
                return -1;
            unsigned attribute = be16(b + off), size = be16(b + off + 2);
            off += 4;
            if (size > n - off)
                return -1;
            if (attribute == 1 || attribute == 0x20) {
                if (size < 4 || b[off] ||
                    ((b[off + 1] != 1 || size != 8) && (b[off + 1] != 2 || size != 20)))
                    return -1;
                mapped = true;
            }
            size_t padded = ((size_t)size + 3) & ~(size_t)3;
            if (padded > n - off)
                return -1;
            off += padded;
        }
        if (type == 0x101 && !mapped)
            return -1;
        m->kind = DPI_UDP_STUN;
        m->request = type == 1;
        m->success = type == 0x101;
        m->error = type == 0x111;
        m->transaction_length = 12;
        memcpy(m->transaction, b + 8, 12);
        return 1;
    }
    if (n == 74 && be16(b + 2) == 70 && (be16(b) == 1 || be16(b) == 2)) {
        unsigned type = be16(b);
        if (type == 1) {
            /* Only the 64-byte address field is unset in requests. Desktop
             * clients can send nonzero bytes in the trailing port field. */
            for (unsigned i = 8; i < 72; ++i)
                if (b[i])
                    return -1;
        } else {
            const uint8_t *end = memchr(b + 8, 0, 64);
            if (!end || end == b + 8 || !be16(b + 72))
                return -1;
            char address[65];
            size_t len = (size_t)(end - b - 8);
            memcpy(address, b + 8, len);
            address[len] = 0;
            uint8_t raw[16];
            if (inet_pton(AF_INET, address, raw) != 1 && inet_pton(AF_INET6, address, raw) != 1)
                return -1;
        }
        m->kind = DPI_UDP_DISCOVERY;
        m->request = type == 1;
        m->success = type == 2;
        m->transaction_length = 4;
        memcpy(m->transaction, b + 4, 4);
        return 1;
    }
    return 0;
}
bool dpi_udp_correlate(const struct dpi_udp_message *request, const struct dpi_udp_message *reply) {
    return request->request && !reply->request && (reply->success || reply->error) &&
           request->kind == reply->kind &&
           request->transaction_length == reply->transaction_length &&
           request->transaction_length &&
           !memcmp(request->transaction, reply->transaction, request->transaction_length);
}
int dpi_udp_observe(struct dpi_udp_flows *flows, uint64_t owner, uint64_t id, const struct pkt *p,
                    bool reply, uint32_t epoch, uint64_t now, struct dpi_udp_observation *out) {
    memset(out, 0, sizeof(*out));
    if (p->proto != 17)
        return 0;
    struct dpi_udp_message message;
    int parsed = dpi_udp_message(p->pl, p->pl_len, &message);
    if (parsed < 0) {
        ++flows->rejected;
        return 0;
    }
    if (!parsed)
        return 0;
    uint64_t tag = dpi_tag_hash(&id, sizeof(id), owner);
    uint16_t index;
    uint32_t generation;
    struct dpi_udp_flow *f = NULL;
    if (dpi_tag_get(&flows->table, tag, &index, &generation) && index < DPI_UDP_FLOWS) {
        struct dpi_udp_flow *s = &flows->slots[index];
        if (s->used && s->generation == generation && s->owner == owner && s->id == id &&
            now >= s->updated && now - s->updated < 10000)
            f = s;
    }
    if (reply) {
        if (!f || !dpi_udp_correlate(&f->request, &message))
            return 0;
        f->replied = true;
        f->updated = now;
        out->flow = f;
        out->response = true;
        out->success = message.success;
        return 1;
    }
    if (!message.request)
        return 0;
    if (f && f->request.kind == message.kind &&
        f->request.transaction_length == message.transaction_length &&
        !memcmp(f->request.transaction, message.transaction, message.transaction_length)) {
        f->updated = now;
        out->flow = f;
        return 1;
    }
    if (!f) {
        struct dpi_udp_flow *old = &flows->slots[0];
        for (unsigned i = 0; i < DPI_UDP_FLOWS; ++i) {
            struct dpi_udp_flow *s = &flows->slots[i];
            if (!s->used || s->updated < old->updated)
                old = s;
            if (!s->used)
                break;
        }
        f = old;
        if (f->used)
            ++flows->evicted;
    }
    memset(f, 0, sizeof(*f));
    f->used = true;
    f->owner = owner;
    f->id = id;
    f->started = f->updated = now;
    f->request = message;
    if (!++flows->serial)
        ++flows->serial;
    f->generation = flows->serial;
    f->target = (struct dpi_target){.family = p->family,
                                    .proto = 17,
                                    .variant = message.kind == DPI_UDP_STUN ? 3 : 4,
                                    .port = p->dport,
                                    .path_epoch = epoch};
    memcpy(f->target.address, p->dst, 16);
    dpi_tag_put(&flows->table, tag, (uint16_t)(f - flows->slots), f->generation);
    out->flow = f;
    return 1;
}
