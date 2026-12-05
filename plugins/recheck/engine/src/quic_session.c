#include "quic_session.h"
#include <string.h>
static uint64_t cid_tag(uint64_t owner, const uint8_t *cid, size_t n) {
    return dpi_tag_hash(cid, (unsigned)n, owner ^ (uint64_t)n);
}
static uint64_t flow_tag(uint64_t owner, uint64_t flow) {
    return dpi_tag_hash(&flow, sizeof(flow), owner);
}
static struct dpi_quic_session *find(struct dpi_quic_sessions *q, const struct dpi_tag_table *table,
                                     uint64_t tag, uint64_t owner, uint64_t now) {
    uint16_t index;
    uint32_t generation;
    if (!dpi_tag_get(table, tag, &index, &generation) || index >= DPI_QUIC_SESSIONS)
        return NULL;
    struct dpi_quic_session *s = &q->sessions[index];
    return s->used && s->generation == generation && s->owner == owner && now >= s->updated &&
                   now - s->updated <= 10000
               ? s
               : NULL;
}
static void alias(struct dpi_quic_sessions *q, struct dpi_quic_session *s, const uint8_t *cid,
                  size_t n) {
    if (n)
        dpi_tag_put(&q->cids, cid_tag(s->owner, cid, n), (uint16_t)(s - q->sessions),
                    s->generation);
}
static bool match(const uint8_t *a, size_t n, const uint8_t *b, size_t m) {
    return n == m && !memcmp(a, b, n);
}
static struct dpi_quic_session *allocate(struct dpi_quic_sessions *q, uint64_t owner, uint64_t flow,
                                         const struct dpi_quic_header *h,
                                         const struct dpi_quic_keys *keys, uint64_t now) {
    struct dpi_quic_session *old = &q->sessions[0];
    for (unsigned i = 0; i < DPI_QUIC_SESSIONS; ++i) {
        struct dpi_quic_session *s = &q->sessions[i];
        if (!s->used || s->updated < old->updated)
            old = s;
        if (!s->used)
            break;
    }
    if (old->used)
        ++q->evicted;
    memset(old, 0, sizeof(*old));
    old->used = true;
    if (!++q->serial)
        ++q->serial;
    old->generation = q->serial;
    old->owner = owner;
    old->flow_id = flow;
    old->version = h->version;
    old->updated = now;
    old->client_keys = *keys;
    old->dcid_len = h->dcid_len;
    old->client_cid_len = h->scid_len;
    memcpy(old->dcid, h->dcid, h->dcid_len);
    memcpy(old->client_cid, h->scid, h->scid_len);
    alias(q, old, old->dcid, old->dcid_len);
    alias(q, old, old->client_cid, old->client_cid_len);
    dpi_tag_put(&q->flows, flow_tag(owner, flow), (uint16_t)(old - q->sessions), old->generation);
    return old;
}
static struct dpi_quic_reassembly *buffer(struct dpi_quic_sessions *q, struct dpi_quic_session *s,
                                          uint64_t now) {
    unsigned index = (unsigned)(s - q->sessions);
    struct dpi_quic_reassembly *old = &q->reassembly[0];
    for (unsigned i = 0; i < DPI_QUIC_REASSEMBLIES; ++i) {
        struct dpi_quic_reassembly *r = &q->reassembly[i];
        if (r->generation == s->generation && r->session == index && now >= r->updated &&
            now - r->updated <= 2000)
            return r;
        if (!r->generation || r->updated < old->updated)
            old = r;
    }
    old->generation = s->generation;
    old->session = (uint16_t)index;
    old->prefix = 0;
    old->updated = now;
    memset(old->present, 0, sizeof(old->present));
    return old;
}
static int hello(struct dpi_quic_sessions *q, struct dpi_quic_session *s,
                 const struct dpi_quic_open *p, uint64_t now) {
    struct dpi_quic_crypto_span spans[DPI_QUIC_CRYPTO_FRAMES];
    unsigned count;
    size_t padding;
    if (dpi_quic_frames(p->plain, p->plain_length, spans, &count, &padding))
        return -1;
    if (!count)
        return 0;
    struct dpi_quic_reassembly *r = buffer(q, s, now);
    for (unsigned i = 0; i < count; ++i)
        for (size_t j = 0; j < spans[i].length; ++j) {
            size_t pos = (size_t)spans[i].offset + j;
            uint8_t value = p->plain[spans[i].data + j], bit = (uint8_t)(1u << (pos & 7u));
            if (r->present[pos >> 3] & bit) {
                if (r->bytes[pos + 5] != value) {
                    r->generation = 0;
                    return -1;
                }
            } else {
                r->bytes[pos + 5] = value;
                r->present[pos >> 3] |= bit;
            }
        }
    while (r->prefix < DPI_QUIC_HELLO && (r->present[r->prefix >> 3] & (1u << (r->prefix & 7u))))
        ++r->prefix;
    r->updated = now;
    if (r->prefix < 4 || r->bytes[5] != 1)
        return 0;
    size_t total = 4u + ((size_t)r->bytes[6] << 16 | (size_t)r->bytes[7] << 8 | r->bytes[8]);
    if (total > DPI_QUIC_HELLO)
        return -1;
    r->bytes[0] = 22;
    r->bytes[1] = 3;
    r->bytes[2] = 3;
    r->bytes[3] = (uint8_t)(total >> 8);
    r->bytes[4] = (uint8_t)total;
    struct pkt tls = {.kind = PL_TLS_CH, .pl = r->bytes, .pl_len = r->prefix + 5};
    char host[254];
    size_t off, len, extension;
    if (!pkt_sni(&tls, host, sizeof(host)) || pkt_tls_sni_span(&tls, &off, &len, &extension))
        return 0;
    if (s->host[0] && strcmp(s->host, host))
        return -1;
    if (!s->host[0])
        strcpy(s->host, host);
    size_t start = off, end = off + len, last_dot = end;
    for (size_t i = off; i < end; ++i)
        if (tls.pl[i] == '.')
            last_dot = i;
    if (last_dot < end) {
        for (size_t i = off; i < last_dot; ++i)
            if (tls.pl[i] == '.')
                start = i + 1;
        end = last_dot;
    }
    s->cut = (uint16_t)(start + (end - start) / 2 - 5);
    return 1;
}
static bool budget(struct dpi_quic_sessions *q, uint64_t now) {
    if (!q->token_started) {
        q->token_started = true;
        q->token_ms = now;
        q->decrypt_tokens = 32;
    }
    if (now >= q->token_ms && now - q->token_ms >= 16) {
        uint64_t add = (now - q->token_ms) / 16;
        q->decrypt_tokens = add >= 32 ? 32 : q->decrypt_tokens + (unsigned)add;
        if (q->decrypt_tokens > 32)
            q->decrypt_tokens = 32;
        q->token_ms = now;
    }
    if (!q->decrypt_tokens)
        return false;
    --q->decrypt_tokens;
    return true;
}
int dpi_quic_feed(struct dpi_quic_sessions *q, uint64_t owner, uint64_t flow, const struct pkt *p,
                  bool reply, uint64_t now, struct dpi_quic_name *out) {
    memset(out, 0, sizeof(*out));
    if (p->proto != 17)
        return 0;
    struct dpi_quic_header h;
    if (dpi_quic_header(p->pl, p->pl_len, &h))
        return 0;
    struct dpi_quic_session *s = NULL;
    if (h.type == DPI_QUIC_SHORT) {
        s = find(q, &q->flows, flow_tag(owner, flow), owner, now);
        if (s && s->flow_id != flow)
            s = NULL;
        if (s) {
            out->session = s;
            out->host = s->host;
        }
        if (s && reply && p->pl_len > 1u + s->client_cid_len &&
            !memcmp(p->pl + 1, s->client_cid, s->client_cid_len))
            out->correlated_reply = true;
        return 0;
    }
    if (h.dcid_len)
        s = find(q, &q->cids, cid_tag(owner, h.dcid, h.dcid_len), owner, now);
    else {
        s = find(q, &q->flows, flow_tag(owner, flow), owner, now);
        if (s && s->flow_id != flow)
            s = NULL;
    }
    if (s && reply && !match(s->client_cid, s->client_cid_len, h.dcid, h.dcid_len))
        s = NULL;
    if (s && !reply && !match(s->dcid, s->dcid_len, h.dcid, h.dcid_len) &&
        !match(s->peer_cid, s->peer_cid_len, h.dcid, h.dcid_len))
        s = NULL;
    if (s) {
        out->session = s;
        out->host = s->host;
    }
    if (h.type != DPI_QUIC_INITIAL) {
        if (s && reply && h.type == DPI_QUIC_HANDSHAKE)
            out->correlated_reply = true;
        if (s && reply && h.type == DPI_QUIC_RETRY && !s->server_initial && !s->retry &&
            h.version == s->version && budget(q, now) &&
            !dpi_quic_retry(p->pl, p->pl_len, s->dcid, s->dcid_len)) {
            s->retry = true;
            s->server_initial = true;
            s->peer_cid_len = h.scid_len;
            memcpy(s->peer_cid, h.scid, h.scid_len);
            alias(q, s, s->peer_cid, s->peer_cid_len);
            out->correlated_reply = true;
        }

        return 0;
    }
    out->initial = true;
    if (reply) {
        if (!s || !budget(q, now))
            return 0;
        struct dpi_quic_keys keys;
        if (dpi_quic_keys(s->version, s->dcid, s->dcid_len, true, &keys) ||
            dpi_quic_open(p->pl, p->pl_len, &keys, s->server_expected, &q->opened)) {
            ++q->rejected;
            return 0;
        }
        if (q->opened.packet_number >= s->server_expected)
            s->server_expected = q->opened.packet_number + 1;
        s->server_initial = true;
        s->peer_cid_len = h.scid_len;
        memcpy(s->peer_cid, h.scid, h.scid_len);
        alias(q, s, s->peer_cid, s->peer_cid_len);
        s->updated = now;
        out->session = s;
        out->correlated_reply = out->authenticated_initial = true;
        ++q->decrypted;
        return 1;
    }
    if (p->pl_len < 1200 || !budget(q, now))
        return 0;
    if (s && s->retry && match(s->peer_cid, s->peer_cid_len, h.dcid, h.dcid_len))
        s = NULL;
    else if (s && s->server_initial)
        return 0;
    struct dpi_quic_keys keys;
    uint64_t expected = 0;
    if (s) {
        if (s->version != h.version || s->tries >= 8)
            return 0;
        keys = s->client_keys;
        expected = s->client_expected;
        ++s->tries;
    } else if (dpi_quic_keys(h.version, h.dcid, h.dcid_len, false, &keys))
        return 0;
    if (dpi_quic_open(p->pl, p->pl_len, &keys, expected, &q->opened)) {
        ++q->rejected;
        return 0;
    }
    if (!s)
        s = allocate(q, owner, flow, &h, &keys, now);
    if (q->opened.packet_number >= s->client_expected)
        s->client_expected = q->opened.packet_number + 1;
    s->updated = now;
    s->flow_id = flow;
    dpi_tag_put(&q->flows, flow_tag(owner, flow), (uint16_t)(s - q->sessions), s->generation);
    ++q->decrypted;
    if (hello(q, s, &q->opened, now) < 0) {
        ++q->rejected;
        return 0;
    }
    out->session = s;
    out->opened = &q->opened;
    out->host = s->host;
    out->cut = s->cut;
    return 1;
}
void dpi_quic_forget(struct dpi_quic_sessions *q, uint64_t now) {
    for (unsigned i = 0; i < DPI_QUIC_SESSIONS; ++i) {
        struct dpi_quic_session *s = &q->sessions[i];
        if (s->used && (now < s->updated || now - s->updated > 10000))
            s->used = false;
    }
    for (unsigned i = 0; i < DPI_QUIC_REASSEMBLIES; ++i) {
        struct dpi_quic_reassembly *r = &q->reassembly[i];
        if (r->generation && (now < r->updated || now - r->updated > 2000))
            r->generation = 0;
    }
}
