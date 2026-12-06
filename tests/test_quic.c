#include "h3.h"
#include "picker.h"
#include "quic_session.h"
#include "quic_transform.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
static void put16(uint8_t *b, unsigned v) {
    b[0] = (uint8_t)(v >> 8);
    b[1] = (uint8_t)v;
}
static size_t vector(const char *path, uint8_t *out) {
    FILE *f = fopen(path, "r");
    assert(f);
    size_t n = 0;
    unsigned byte;
    while (fscanf(f, "%2x", &byte) == 1) {
        assert(n < 4096);
        out[n++] = (uint8_t)byte;
    }
    assert(!ferror(f));
    fclose(f);
    return n;
}
static size_t udp(uint8_t *out, bool v6, const uint8_t *body, size_t n) {
    size_t ip = v6 ? 40 : 20;
    memset(out, 0, ip + 8);
    if (v6) {
        out[0] = 0x60;
        out[6] = 17;
        out[7] = 56;
        out[23] = 1;
        out[39] = 2;
        put16(out + 4, (unsigned)n + 8);
    } else {
        out[0] = 0x45;
        out[8] = 56;
        out[9] = 17;
        out[12] = 192;
        out[15] = 1;
        out[16] = 203;
        out[19] = 2;
        put16(out + 2, (unsigned)n + 28);
    }
    put16(out + ip, 50000);
    put16(out + ip + 2, 443);
    put16(out + ip + 4, (unsigned)n + 8);
    memcpy(out + ip + 8, body, n);
    assert(!dpi_packet_checksums(out, ip + 8 + n));
    return ip + 8 + n;
}
static uint16_t fold(const uint8_t *b, size_t n, uint32_t s) {
    for (size_t i = 0; i < n; i += 2)
        s += (unsigned)b[i] << 8 | (i + 1 < n ? b[i + 1] : 0);
    while (s >> 16)
        s = (s & 65535) + (s >> 16);
    return (uint16_t)s;
}
static void checksum(const uint8_t *b, size_t n) {
    bool v6 = b[0] >> 4 == 6;
    size_t ip = v6 ? 40 : 20;
    uint32_t s = fold(b + (v6 ? 8 : 12), v6 ? 32 : 8, 0) + (uint32_t)(n - ip) + 17;
    assert(fold(b + ip, n - ip, s) == 65535);
    if (!v6)
        assert(fold(b, 20, 0) == 65535);
}
static void varints(void) {
    const uint64_t values[] = {0, 63, 64, 16383, 16384, UINT64_C(1) << 30, (UINT64_C(1) << 62) - 1};
    for (unsigned i = 0; i < sizeof(values) / sizeof(*values); ++i) {
        uint8_t b[8];
        size_t n = dpi_quic_varint_write(b, sizeof(b), values[i], 0), used;
        uint64_t v;
        assert(n && !dpi_quic_varint(b, n, &v, &used) && v == values[i] && used == n);
        for (size_t cut = 0; cut < n; ++cut)
            assert(dpi_quic_varint(b, cut, &v, &used) == -1);
    }
    uint8_t b[8];
    assert(!dpi_quic_varint_write(b, sizeof(b), UINT64_C(1) << 62, 0));
}
static void crypto(uint32_t version, const char *path) {
    uint8_t b[4096], sealed[4096], changed[4096], packet[4096], record[4096], stream[4096],
        seen[4096];
    size_t n = vector(path, b);
    assert(n == 1200);
    struct dpi_quic_header h;
    assert(!dpi_quic_header(b, n, &h) && h.version == version);
    struct dpi_quic_keys keys;
    assert(!dpi_quic_keys(h.version, h.dcid, h.dcid_len, false, &keys));
    static struct dpi_quic_open opened, reopened;
    assert(!dpi_quic_open(b, n, &keys, 0, &opened));
    assert(opened.packet_number == 2);
    size_t written;
    assert(!dpi_quic_seal(&opened, &keys, opened.plain, opened.plain_length, sealed, sizeof(sealed),
                          &written));
    assert(written == n && !memcmp(sealed, b, n));
    for (size_t cut = 0; cut < n; ++cut)
        assert(dpi_quic_open(b, cut, &keys, 0, &reopened) == -1);
    memcpy(changed, b, n);
    changed[n - 1] ^= 1;
    assert(dpi_quic_open(changed, n, &keys, 0, &reopened) == -1 && !reopened.plain_length);
    struct dpi_quic_crypto_span spans[DPI_QUIC_CRYPTO_FRAMES];
    unsigned count;
    size_t padding;
    assert(!dpi_quic_frames(opened.plain, opened.plain_length, spans, &count, &padding) &&
           count == 1 && padding > 500);
    size_t hello = spans[0].length;
    assert(hello + 5 < sizeof(record));
    record[0] = 22;
    record[1] = 3;
    record[2] = 3;
    put16(record + 3, (unsigned)hello);
    memcpy(record + 5, opened.plain + spans[0].data, hello);
    struct pkt tls = {.kind = PL_TLS_CH, .pl = record, .pl_len = hello + 5};
    size_t host, len, extension;
    assert(!pkt_tls_sni_span(&tls, &host, &len, &extension));
    char name[254];
    assert(pkt_sni(&tls, name, sizeof(name)) && !strcmp(name, "example.com"));
    size_t split = host - 5 + len / 2;
    for (unsigned disorder = 0; disorder < 2; ++disorder) {
        size_t bytes;
        assert(dpi_quic_reframe(&opened, split, disorder != 0, changed, sizeof(changed), &bytes) ==
                   1 &&
               bytes == opened.plain_length);
        assert(!dpi_quic_seal(&opened, &keys, changed, bytes, sealed, sizeof(sealed), &written));
        assert(!dpi_quic_open(sealed, written, &keys, 0, &reopened));
        assert(reopened.packet_number == opened.packet_number &&
               !dpi_quic_frames(reopened.plain, reopened.plain_length, spans, &count, &padding) &&
               count == 2);
        assert((spans[0].offset == 0) == (!disorder));
        memset(stream, 0, sizeof(stream));
        memset(seen, 0, sizeof(seen));
        size_t total = 0;
        for (unsigned i = 0; i < count; ++i) {
            assert(spans[i].offset + spans[i].length <= hello);
            for (size_t k = 0; k < spans[i].length; ++k) {
                assert(!seen[spans[i].offset + k]);
                seen[spans[i].offset + k] = 1;
            }
            memcpy(stream + spans[i].offset, reopened.plain + spans[i].data, spans[i].length);
            total += spans[i].length;
        }
        assert(total == hello && !memcmp(stream, record + 5, hello));
    }
    /* Coalesced later packets are byte-for-byte preserved; one wire Initial
     * retains the sender's original PN, avoiding ACKs for unsent packet IDs. */
    static const uint8_t tail[] = {0x41, 0x22, 0x13, 0x04, 0x55, 0x16, 0x27, 0x38};
    memcpy(b + n, tail, sizeof(tail));
    const char *mods[] = {"quic-fake", "quic-split", "quic-disorder", "quic-fake,quic-disorder"};
    static struct dpi_batch batch;
    for (unsigned v6 = 0; v6 < 2; ++v6)
        for (unsigned i = 0; i < 4; ++i) {
            size_t length = udp(packet, v6 != 0, b, n + sizeof(tail));
            struct dpi_recipe r;
            assert(!dpi_recipe_parse(mods[i], &r) && dpi_backend_supported(&r, 17));
            assert(dpi_quic_backend(packet, length, &r, &opened, &keys, split, &batch) == 1 &&
                   batch.count == (i == 3 ? 2u : 1u));
            assert(batch.drop_original == (i != 0));
            for (unsigned j = 0; j < batch.count; ++j) {
                struct pkt p;
                assert(!pkt_parse(batch.packets[j].data, batch.packets[j].length, &p));
                checksum(batch.packets[j].data, batch.packets[j].length);
                if (i == 0 || (i == 3 && j == 0)) {
                    struct dpi_quic_header fake;
                    struct dpi_quic_keys fk;
                    assert(!dpi_quic_header(p.pl, p.pl_len, &fake) && fake.version == version &&
                           fake.scid_len == 8);
                    assert(fake.dcid_len != h.dcid_len || memcmp(fake.dcid, h.dcid, h.dcid_len));
                    assert(!dpi_quic_keys(version, fake.dcid, fake.dcid_len, false, &fk) &&
                           !dpi_quic_open(p.pl, p.pl_len, &fk, 0, &reopened));
                } else {
                    assert(!dpi_quic_open(p.pl, p.pl_len, &keys, 0, &reopened));
                    assert(reopened.packet_number == 2);
                    assert(p.pl_len == reopened.wire.packet_length + sizeof(tail) &&
                           !memcmp(p.pl + reopened.wire.packet_length, tail, sizeof(tail)));
                }
            }
        }
    struct dpi_target video={.proto=17,.variant=version==DPI_QUIC_V1?1:2,.port=443,.host="r1.googlevideo.com"};
    struct dpi_recipe pool[DPI_MAX_CANDIDATES];
    assert(dpi_compose_target(&video,NULL,DPI_STAGE_HANDSHAKE,0,pool)==7);
    assert(pool[1].id==107&&pool[2].id==106);
    static const uint8_t expected[620]={0x40};
    for(unsigned v6=0;v6<2;++v6){
        size_t length=udp(packet,v6!=0,b,n+sizeof(tail));memcpy(sealed,packet,length);
        assert(dpi_quic_backend(packet,length,&pool[1],&opened,&keys,split,&batch)==1);
        assert(batch.count==2&&!batch.drop_original&&!memcmp(sealed,packet,length));
        for(unsigned j=0;j<2;++j){
            const struct dpi_generated *g=&batch.packets[j];struct pkt p;
            assert(!pkt_parse(g->data,g->length,&p));checksum(g->data,g->length);
            assert(p.sport==50000&&p.dport==443&&p.pl_len==620&&!memcmp(p.pl,expected,620));
            assert(g->length==batch.packets[0].length&&!memcmp(g->data,batch.packets[0].data,g->length));
        }
        assert(!dpi_udp_quic_fake(packet,length,&pool[1],&batch)&&!batch.count);
        assert(dpi_quic_backend(packet,length,&pool[2],&opened,&keys,split,&batch)==1);
        assert(batch.count==2&&!batch.drop_original);
        struct pkt p0,p1;struct dpi_quic_header h0,h1;
        assert(!pkt_parse(batch.packets[0].data,batch.packets[0].length,&p0));
        assert(!pkt_parse(batch.packets[1].data,batch.packets[1].length,&p1));
        assert(!dpi_quic_header(p0.pl,p0.pl_len,&h0)&&!dpi_quic_header(p1.pl,p1.pl_len,&h1));
        assert(h0.dcid_len==8&&h1.dcid_len==8&&memcmp(h0.dcid,h1.dcid,8));
    }
    /* Truncated PN is reconstructed around the receive window. */
    opened.packet_number = 257;
    opened.pn_length = 1;
    opened.header[0] &= 0xfcu;
    opened.header_length = opened.wire.pn_offset + 1;
    opened.header[opened.wire.pn_offset] = 1;
    assert(!dpi_quic_seal(&opened, &keys, opened.plain, opened.plain_length, sealed, sizeof(sealed),
                          &written));
    assert(!dpi_quic_open(sealed, written, &keys, 256, &reopened) && reopened.packet_number == 257);
    assert(dpi_quic_open(sealed, written, &keys, 0, &reopened) == -1);
}
static size_t unhex(const char *s, uint8_t *b) {
    size_t n = 0;
    unsigned v;
    while (sscanf(s, "%2x", &v) == 1) {
        b[n++] = (uint8_t)v;
        s += 2;
    }
    return n;
}
static void discovery_fakes(void) {
    uint8_t request[74]={0,1,0,70,0,8,0x9a,0x0e},packet[256],original[256];
    request[72]=0x2d;request[73]=0x31;
    struct dpi_recipe recipe={.id=203,.count=1,.mods={{.kind=DPI_MOD_FAKE_QUIC,.repeats=3}}};
    for(unsigned family=0;family<2;++family){
        size_t length=udp(packet,family!=0,request,sizeof(request));memcpy(original,packet,length);
        struct dpi_batch batch;assert(dpi_udp_quic_fake(packet,length,&recipe,&batch)==1);
        assert(batch.count==3&&!batch.drop_original&&!memcmp(original,packet,length));
        uint8_t previous[8]={0};
        for(unsigned i=0;i<batch.count;++i){struct pkt p;struct dpi_quic_header h;struct dpi_quic_keys keys;struct dpi_quic_open opened;
            assert(!pkt_parse(batch.packets[i].data,batch.packets[i].length,&p));
            assert(p.pl_len==1200&&p.sport==50000&&p.dport==443);checksum(batch.packets[i].data,batch.packets[i].length);
            assert(!dpi_quic_header(p.pl,p.pl_len,&h)&&h.dcid_len==8);
            assert(memcmp(previous,h.dcid,8));memcpy(previous,h.dcid,8);
            assert(!dpi_quic_keys(h.version,h.dcid,h.dcid_len,false,&keys));
            assert(!dpi_quic_open(p.pl,p.pl_len,&keys,0,&opened));
        }
        struct dpi_recipe hybrid={.id=205,.count=2,.mods={{.kind=DPI_MOD_FAKE_STUN,.repeats=2},{.kind=DPI_MOD_FAKE_QUIC,.repeats=3}}};
        assert(dpi_udp_quic_fake(packet,length,&hybrid,&batch)==1&&batch.count==5&&!batch.drop_original);
        assert(!memcmp(original,packet,length));
        for(unsigned i=0;i<batch.count;++i){struct pkt p;assert(!pkt_parse(batch.packets[i].data,batch.packets[i].length,&p));
            assert(p.pl_len==(i<2?100u:1200u));checksum(batch.packets[i].data,batch.packets[i].length);
        }
        memset(request,0x80,sizeof(request));length=udp(packet,family!=0,request,sizeof(request));
        assert(!dpi_udp_quic_fake(packet,length,&recipe,&batch)&&!batch.count);
        assert(!dpi_udp_quic_fake(packet,length,&hybrid,&batch)&&!batch.count);
        memset(request,0,sizeof(request));request[1]=1;request[3]=70;request[72]=0x2d;request[73]=0x31;
    }
}
static void retry(void) {
    const char *vectors[] = {
        "ff000000010008f067a5502a4262b5746f6b656e04a265ba2eff4d829058fb3f0f2496ba",
        "cf6b3343cf0008f067a5502a4262b5746f6b656ec8646ce8bfe33952d955543665dcc7b6"};
    uint8_t dcid[8], b[64];
    unhex("8394c8f03e515708", dcid);
    for (unsigned i = 0; i < 2; ++i) {
        size_t n = unhex(vectors[i], b);
        assert(!dpi_quic_retry(b, n, dcid, 8));
        for (size_t cut = 0; cut < n; ++cut)
            assert(dpi_quic_retry(b, cut, dcid, 8) == -1);
        b[n - 1] ^= 1;
        assert(dpi_quic_retry(b, n, dcid, 8) == -1);
        b[n - 1] ^= 1;
        dcid[0] ^= 1;
        assert(dpi_quic_retry(b, n, dcid, 8) == -1);
        dcid[0] ^= 1;
    }
}
static void h3(void) {
    /* Independently encoded by pylsqpack, including Huffman values. */
    uint8_t block[100], stream[70000];
    size_t n = unhex("0000d9548471b6d9735f1d901d75d0620d263d4c1c892a56426c28e9", block);
    unsigned status;
    uint64_t length;
    bool known;
    assert(!dpi_h3_qpack(block, n, &status, &length, &known) && status == 200 && known &&
           length == 65536);
    for (size_t cut = 0; cut < n; ++cut) {
        int r = dpi_h3_qpack(block, cut, &status, &length, &known);
        if (!r)
            assert(!known || length == 65536);
    }
    size_t off = 0;
    stream[off++] = 1;
    off += dpi_quic_varint_write(stream + off, sizeof(stream) - off, n, 0);
    memcpy(stream + off, block, n);
    off += n;
    stream[off++] = 0;
    off += dpi_quic_varint_write(stream + off, sizeof(stream) - off, 65536, 0);
    memset(stream + off, 'x', 65536);
    off += 65536;
    static struct dpi_h3 parser;
    memset(&parser, 0, sizeof(parser));
    for (size_t i = 0; i < off; ++i)
        assert(!dpi_h3_feed(&parser, stream + i, 1));
    assert(dpi_h3_finished(&parser) && parser.status == 200 && parser.body_bytes == 65536);
    memset(&parser, 0, sizeof(parser));
    assert(!dpi_h3_feed(&parser, stream, off - 1) && !dpi_h3_finished(&parser));
    assert(!dpi_h3_feed(&parser, stream + off - 1, 1) && dpi_h3_finished(&parser));
    /* Final 301/404 HEADERS do not suffice; consume the DATA frame too. */
    const uint8_t h301[]={1,8,0,0,0x5f,9,3,'3','0','1',0,3,'a','b','c'};
    const uint8_t h404[]={1,3,0,0,0xdb,0,3,'a','b','c'};
    const uint8_t *errors[]={h301,h404};
    const size_t sizes[]={sizeof(h301),sizeof(h404)};
    for(unsigned i=0;i<2;++i){
        memset(&parser,0,sizeof(parser));
        assert(!dpi_h3_feed(&parser,errors[i],sizes[i]-1)&&!dpi_h3_finished(&parser));
        assert(!dpi_h3_feed(&parser,errors[i]+sizes[i]-1,1)&&dpi_h3_finished(&parser));
        assert(parser.status==(i?404u:301u)&&parser.body_bytes==3);
    }
    const uint8_t dynamic[] = {1, 0, 0xd9};
    assert(dpi_h3_qpack(dynamic, sizeof(dynamic), &status, &length, &known) == -1);
    const uint8_t eos[] = {0, 0, 0x54, 0x84, 0xff, 0xff, 0xff, 0xff};
    assert(dpi_h3_qpack(eos, sizeof(eos), &status, &length, &known) == -1);
    const uint8_t data_first[] = {0, 1, 'x'};
    memset(&parser, 0, sizeof(parser));
    assert(dpi_h3_feed(&parser, data_first, sizeof(data_first)) == -1);
    uint8_t oversized[9] = {1};
    size_t size = dpi_quic_varint_write(oversized + 1, 8, DPI_H3_HEADERS + 1, 0);
    memset(&parser, 0, sizeof(parser));
    assert(dpi_h3_feed(&parser, oversized, size + 1) == -1);
}
static void sessions(void) {
    static struct dpi_quic_sessions sessions;
    uint8_t bytes[4096];size_t n=vector("tests/fixtures/quic-rfc9001-client.hex",bytes);
    struct pkt p={.proto=17,.family=4,.pl=bytes,.pl_len=n};
    struct dpi_quic_name name;
    assert(dpi_quic_feed(&sessions,7,42,&p,false,1000,&name)==1);
    assert(name.session&&!strcmp(name.host,"example.com"));
    struct dpi_quic_session *session=name.session;
    uint8_t short_packet[32]={0x40};p.pl=short_packet;p.pl_len=sizeof(short_packet);
    (void)dpi_quic_feed(&sessions,7,42,&p,true,1001,&name);
    assert(name.session==session&&name.correlated_reply); /* vector uses zero SCID */
    session->flow_id=99; /* A hash/tag match cannot authorize another tuple. */
    (void)dpi_quic_feed(&sessions,7,42,&p,true,1002,&name);
    assert(!name.session&&!name.correlated_reply);
}
static void h3_request_path(void) {
    uint8_t out[768];
    size_t n=dpi_h3_request("unit.test",8443,"/asset",out,sizeof(out)),w;
    uint64_t len;
    assert(n&&out[0]==1&&!dpi_quic_varint(out+1,n-1,&len,&w)&&len==n-1-w);
    /* Статическое имя :path (индекс 1), затем точное значение и :authority. */
    const uint8_t prefix[]={0,0,0xd1,0xd7,0x51,6,'/','a','s','s','e','t',0x50,14};
    assert(len>=sizeof(prefix)+14&&!memcmp(out+1+w,prefix,sizeof(prefix)));
    assert(!memcmp(out+1+w+sizeof(prefix),"unit.test:8443",14));
    assert(!dpi_h3_request("unit.test",8443,"/asset",out,n-1));
    assert(!dpi_h3_request("unit.test",443,"/asset?sig=secret",out,sizeof(out)));
    n=dpi_h3_request("unit.test",443,"/",out,sizeof(out));
    assert(n&&!dpi_quic_varint(out+1,n-1,&len,&w)&&out[1+w+4]==0xc1);
}
int main(void) {
    h3_request_path();
    discovery_fakes();
    sessions();
    h3();
    retry();
    varints();
    crypto(DPI_QUIC_V1, "tests/fixtures/quic-rfc9001-client.hex");
    crypto(DPI_QUIC_V2, "tests/fixtures/quic-rfc9369-client.hex");
    puts("QUIC v1/v2 RFC vectors, AEAD, CRYPTO conservation, default620 and independent fake CIDs passed");
    return 0;
}
