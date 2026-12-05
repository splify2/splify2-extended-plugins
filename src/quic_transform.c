#include "quic_transform.h"
#include "udp.h"
#include "../vendor/zapret2/quic_seed.h"
#include <openssl/rand.h>
#include <string.h>
static void put16(uint8_t *p, unsigned v) {
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}
static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}
static int frame(uint8_t *out, size_t cap, size_t *off, uint64_t position, const uint8_t *data,
                 size_t n) {
    if (*off >= cap)
        return -1;
    out[(*off)++] = 6;
    size_t bytes = dpi_quic_varint_write(out + *off, cap - *off, position, 0);
    if (!bytes)
        return -1;
    *off += bytes;
    bytes = dpi_quic_varint_write(out + *off, cap - *off, n, 0);
    if (!bytes)
        return -1;
    *off += bytes;
    if (n > cap - *off)
        return -1;
    memcpy(out + *off, data, n);
    *off += n;
    return 0;
}
int dpi_quic_reframe(const struct dpi_quic_open *p, size_t absolute_cut, bool disorder,
                     uint8_t *out, size_t cap, size_t *written) {
    struct dpi_quic_crypto_span spans[DPI_QUIC_CRYPTO_FRAMES];
    unsigned count;
    size_t padding;
    if (dpi_quic_frames(p->plain, p->plain_length, spans, &count, &padding) || !count)
        return 0;
    const struct dpi_quic_crypto_span *chosen = NULL;
    size_t cut = 0;
    for (unsigned i = 0; i < count; ++i)
        if (absolute_cut > spans[i].offset && absolute_cut - spans[i].offset < spans[i].length) {
            chosen = &spans[i];
            cut = absolute_cut - (size_t)spans[i].offset;
            break;
        }
    if (!chosen)
        for (unsigned i = 0; i < count; ++i)
            if (!spans[i].offset && spans[i].length > 1) {
                chosen = &spans[i];
                cut = 1;
                break;
            }
    if (!chosen)
        return 0;
    if (chosen->frame > cap)
        return -1;
    memcpy(out, p->plain, chosen->frame);
    size_t off = chosen->frame;
    size_t positions[2] = {0, cut}, lengths[2] = {cut, chosen->length - cut};
    for (unsigned i = 0; i < 2; ++i) {
        unsigned part = disorder ? 1 - i : i;
        if (frame(out, cap, &off, chosen->offset + positions[part],
                  p->plain + chosen->data + positions[part], lengths[part]))
            return -1;
    }
    size_t tail_start = chosen->data + chosen->length, tail_end = p->plain_length - padding;
    if (tail_start > tail_end || tail_end - tail_start > cap - off)
        return -1;
    memcpy(out + off, p->plain + tail_start, tail_end - tail_start);
    off += tail_end - tail_start;
    size_t final = off > p->plain_length ? off : p->plain_length;
    if (final > cap)
        return -1;
    memset(out + off, 0, final - off);
    *written = final;
    return 1;
}
static int datagram(struct dpi_generated *g, const uint8_t *b, const struct pkt *p,
                    const uint8_t *body, size_t n) {
    size_t prefix = (size_t)(p->pl - b);
    if (prefix < 8 || n > DPI_BACKEND_PACKET - prefix)
        return -1;
    memcpy(g->data, b, prefix);
    memcpy(g->data + prefix, body, n);
    g->length = prefix + n;
    put16(g->data + prefix - 4, (unsigned)(n + 8));
    if (p->family == 4)
        put16(g->data + 2, (unsigned)g->length);
    else
        put16(g->data + 4, (unsigned)(g->length - 40));
    return dpi_packet_checksums(g->data, g->length);
}
static int fake(uint32_t version, uint8_t *out, size_t cap, size_t *n) {
    struct dpi_quic_keys keys;
    /* Зерно одно и то же: расшифровывается один раз, дальше копия готового
     * открытого пакета, а не новый AES-GCM на каждую поддельную датаграмму. */
    static struct dpi_quic_open seed;
    static bool seed_ready;
    if (!seed_ready) {
        struct dpi_quic_header h;
        if (dpi_quic_header(dpi_quic_seed, sizeof(dpi_quic_seed), &h) ||
            dpi_quic_keys(h.version, h.dcid, h.dcid_len, false, &keys) ||
            dpi_quic_open(dpi_quic_seed, sizeof(dpi_quic_seed), &keys, 0, &seed))
            return -1;
        seed_ready = true;
    }
    struct dpi_quic_open p = seed;
    uint8_t cid[16];
    if (RAND_bytes(cid, sizeof(cid)) != 1)
        return -1;
    /* Independent DCID/SCID: a reply to this fake cannot count as a reply to
     * the real connection, including clients that use a zero-length SCID. */
    p.header[0] = version == DPI_QUIC_V1 ? 0xc3 : 0xd3;
    put32(p.header + 1, version);
    p.header[5] = 8;
    memcpy(p.header + 6, cid, 8);
    p.header[14] = 8;
    memcpy(p.header + 15, cid + 8, 8);
    p.header[23] = 0;
    p.wire.length_offset = 24;
    p.wire.length_width = 2;
    p.wire.pn_offset = 26;
    p.pn_length = 4;
    p.packet_number = 0;
    p.header_length = 30;
    memset(p.header + 26, 0, 4);
    struct dpi_quic_crypto_span spans[DPI_QUIC_CRYPTO_FRAMES];
    unsigned count;
    size_t padding;
    if (dpi_quic_frames(p.plain, p.plain_length, spans, &count, &padding))
        return -1;
    size_t desired = 1200 - p.header_length - 16;
    if (p.plain_length > desired && p.plain_length - desired > padding)
        return -1;
    if (p.plain_length < desired)
        memset(p.plain + p.plain_length, 0, desired - p.plain_length);
    p.plain_length = desired;
    if (dpi_quic_keys_fresh(version, cid, 8, false, &keys))
        return -1;
    return dpi_quic_seal(&p, &keys, p.plain, p.plain_length, out, cap, n);
}
int dpi_udp_quic_fake(const uint8_t *b,size_t n,const struct dpi_recipe *r,struct dpi_batch *batch) {
    batch->count=0;batch->drop_original=false;
    struct pkt p;struct dpi_udp_message message;
    if(pkt_parse(b,n,&p)||p.proto!=17||n>DPI_BACKEND_PACKET||
       !((r->count==1&&r->mods[0].kind==DPI_MOD_FAKE_QUIC)||
         (r->count==2&&r->mods[0].kind==DPI_MOD_FAKE_STUN&&r->mods[1].kind==DPI_MOD_FAKE_QUIC))||!dpi_backend_supported(r,17)||
       dpi_udp_message(p.pl,p.pl_len,&message)!=1||!message.request)return 0;
    const struct dpi_modification *mod=&r->mods[r->count-1];
    if(mod->position!=DPI_UDP_FRESH)return 0; /* Raw discovery обслуживает backend.c. */
    if(r->count==2){struct dpi_recipe stun=*r;stun.count=1;
        int built=dpi_backend_build(b,n,&stun,batch);if(built<=0)return built;}
    uint8_t body[1200];
    for(unsigned i=0;i<mod->repeats;++i){size_t length;
        if(batch->count==DPI_BACKEND_BATCH||fake(DPI_QUIC_V1,body,sizeof(body),&length)||
           datagram(&batch->packets[batch->count],b,&p,body,length))return -1;
        ++batch->count;
    }
    return 1;
}
int dpi_quic_backend(const uint8_t *b, size_t n, const struct dpi_recipe *r,
                     const struct dpi_quic_open *opened, const struct dpi_quic_keys *keys,
                     size_t cut, struct dpi_batch *batch) {
    batch->count = 0;
    batch->drop_original = false;
    struct pkt p;
    if (pkt_parse(b, n, &p) || p.proto != 17 || n > DPI_BACKEND_PACKET || !opened || !keys ||
        !dpi_backend_supported(r, 17))
        return 0;
    if (opened->wire.type != DPI_QUIC_INITIAL || opened->wire.packet_length > p.pl_len)
        return 0;
    for(unsigned i=0;i<r->count;++i)
        if(r->mods[i].kind==DPI_MOD_FAKE_STUN||
           (r->mods[i].kind==DPI_MOD_FAKE_QUIC&&r->mods[i].position==DPI_UDP_RAW_DBANK))return 0;
    struct dpi_quic_crypto_span spans[DPI_QUIC_CRYPTO_FRAMES];
    unsigned count;
    size_t padding;
    if (dpi_quic_frames(opened->plain, opened->plain_length, spans, &count, &padding) || !count)
        return 0;
    uint8_t body[DPI_QUIC_PACKET_MAX], plain[DPI_QUIC_PACKET_MAX];
    for (unsigned i = 0; i < r->count; ++i) {
        const struct dpi_modification *m = &r->mods[i];
        if (m->kind == DPI_MOD_FAKE_QUIC) {
            if(m->position==DPI_UDP_RAW_DEFAULT620){
                static const uint8_t default620[620]={0x40};
                return dpi_udp_raw_repeat(b,&p,default620,sizeof(default620),m->repeats,batch);
            }
            for (unsigned j = 0; j < m->repeats; ++j) {
                size_t bytes;
                if (batch->count == DPI_BACKEND_BATCH ||
                    fake(opened->wire.version, body, sizeof(body), &bytes) ||
                    datagram(&batch->packets[batch->count], b, &p, body, bytes))
                    return -1;
                ++batch->count;
            }
        } else {
            size_t bytes, total;
            int result = dpi_quic_reframe(opened, cut, m->kind == DPI_MOD_QUIC_DISORDER, plain,
                                          sizeof(plain), &bytes);
            if (result <= 0)
                return result;
            if (dpi_quic_seal(opened, keys, plain, bytes, body, sizeof(body), &total))
                return -1;
            size_t tail = p.pl_len - opened->wire.packet_length;
            if (tail > sizeof(body) - total)
                return -1;
            memcpy(body + total, p.pl + opened->wire.packet_length, tail);
            total += tail;
            if (total > p.pl_len && total > (p.family == 4 ? 1472u : 1232u))
                return 0;
            if (batch->count == DPI_BACKEND_BATCH ||
                datagram(&batch->packets[batch->count], b, &p, body, total))
                return -1;
            ++batch->count;
            batch->drop_original = true;
        }
    }
    return batch->count ? 1 : 0;
}
