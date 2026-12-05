#include <string.h>
#include <strings.h>
#include <ctype.h>
#include <stdbool.h>
#include "pkt.h"

static uint16_t be16(const uint8_t *p) { return (uint16_t)(p[0] << 8 | p[1]); }
static uint32_t be32(const uint8_t *p) {
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static enum pl_kind classify_tcp(const uint8_t *d, size_t n) {
    if (!n)
        return PL_NONE;
    /* Запись TLS: тип, версия 3.x, длина. */
    if (n >= 6 && d[1] == 3 && d[2] <= 4) {
        if (d[0] == 22)
            return d[5] == 1 ? PL_TLS_CH : d[5] == 2 ? PL_TLS_SH : PL_TLS_DATA;
        if (d[0] == 21)
            return PL_TLS_ALERT;
        if (d[0] == 20 || d[0] == 23)
            return PL_TLS_DATA;
    }
    if (n >= 5 && (!memcmp(d, "GET ", 4) || !memcmp(d, "POST ", 5) || !memcmp(d, "HEAD ", 5)))
        return PL_HTTP_REQ;
    return PL_OTHER;
}

static enum pl_kind classify_udp(const uint8_t *d, size_t n) {
    if (!n)
        return PL_NONE;
    /* QUIC long header: старший бит 1, фиксированный бит 1, тип пакета 0 (Initial) у v1;
     * у v2 Initial — тип 1, версия 0x6b3343cf. Версия 0 — согласование, не Initial. */
    if (n >= 1200 && (d[0] & 0xc0) == 0xc0) {
        uint32_t ver = be32(d + 1);
        unsigned type = (d[0] >> 4) & 3;
        if ((ver == 1 && type == 0) || (ver == 0x6b3343cf && type == 1))
            return PL_QUIC_INIT;
    }
    return PL_OTHER;
}

static int parse(const uint8_t *b, size_t n, struct pkt *p,bool headers) {
    size_t captured=n;
    memset(p, 0, sizeof(*p));
    if (n < 20)
        return -1;
    size_t off;
    unsigned v = b[0] >> 4;
    if (v == 4) {
        size_t ihl = (size_t)(b[0] & 15) * 4;
        if (ihl < 20 || n < ihl)
            return -1;
        if (be16(b + 6) & 0x3fff)        /* не первый фрагмент — заголовка L4 в нём нет */
            return -1;
        p->family = 4;
        p->proto = b[9];
        p->ttl = b[8];
        p->ipid = be16(b + 4);
        memcpy(p->src, b + 12, 4);
        memcpy(p->dst, b + 16, 4);
        size_t tot = be16(b + 2);
        if (tot < ihl || (!headers&&tot > n)) return -1;
        n = tot;
        off = ihl;
    } else if (v == 6) {
        if (n < 40)
            return -1;
        p->family = 6;
        p->proto = b[6];
        p->ttl = b[7];
        memcpy(p->src, b + 8, 16);
        memcpy(p->dst, b + 24, 16);
        size_t total = 40u + be16(b + 4);
        if ((!headers&&total > n) || total == 40) return -1;
        n = total;
        off = 40;
        /* Bounded extension traversal; fragmented datagrams need reassembly. */
        unsigned extensions = 0;
        while (p->proto == 0 || p->proto == 43 || p->proto == 60 || p->proto == 51) {
            if (++extensions > 8 || n - off < 2 || off>captured || captured-off<2) return -1;
            size_t len = p->proto == 51 ? ((size_t)b[off + 1] + 2) * 4
                                             : ((size_t)b[off + 1] + 1) * 8;
            if (len > n - off || len>captured-off) return -1;
            p->proto = b[off];
            off += len;
        }
    } else
        return -1;

    if (p->proto == 6) {
        if (n < off + 20 || captured < off + 20)
            return -1;
        const uint8_t *t = b + off;
        size_t doff = (size_t)(t[12] >> 4) * 4;
        if (doff < 20 || n < off + doff || captured < off + doff)
            return -1;
        p->sport = be16(t);
        p->dport = be16(t + 2);
        p->seq = be32(t + 4);
        p->ack = be32(t + 8);
        p->tcp_flags = t[13];
        p->win = be16(t + 14);
        p->tcp_header_len=(uint8_t)doff;p->tcp_options=PKT_TCP_OPTIONS_VALID;
        for(size_t pos=20;pos<doff;){
            uint8_t option=t[pos];if(!option)break;if(option==1){++pos;continue;}
            if(pos+2>doff||t[pos+1]<2||t[pos+1]>doff-pos){p->tcp_options=0;break;}
            if(option==8){if(t[pos+1]!=10||(p->tcp_options&PKT_TCP_TIMESTAMP)){p->tcp_options=0;break;}p->tcp_options|=PKT_TCP_TIMESTAMP;}
            if(option==19){if(t[pos+1]!=18||(p->tcp_options&PKT_TCP_MD5)){p->tcp_options=0;break;}p->tcp_options|=PKT_TCP_MD5;}
            pos+=t[pos+1];
        }
        p->pl = headers?NULL:t + doff;
        p->pl_len = n - off - doff;
        p->kind = headers?(p->pl_len?PL_OTHER:PL_NONE):classify_tcp(p->pl, p->pl_len);
    } else if (p->proto == 17) {
        if (n < off + 8 || captured < off + 8)
            return -1;
        const uint8_t *u = b + off;
        p->sport = be16(u);
        p->dport = be16(u + 2);
        size_t ulen = be16(u + 4);
        if (ulen < 8 || ulen > n - off) return -1;
        p->pl = headers?NULL:u + 8;
        p->pl_len = ulen - 8;
        p->kind = headers?(p->pl_len?PL_OTHER:PL_NONE):classify_udp(p->pl, p->pl_len);
    } else
        return -1;
    return 0;
}
int pkt_parse(const uint8_t *b,size_t n,struct pkt *p){return parse(b,n,p,false);}
int pkt_parse_headers(const uint8_t *b,size_t n,struct pkt *p){return parse(b,n,p,true);}

static size_t put_name(const uint8_t *s, size_t len, char *out, size_t outsz) {
    if (!len || len >= outsz)
        return 0;
    for (size_t i = 0; i < len; i++) {
        unsigned char c = s[i];
        if (c <= 0x20 || c >= 0x7f)
            return 0;
        out[i] = (char)tolower(c);
    }
    out[len] = 0;
    return len;
}

int pkt_tls_sni_span(const struct pkt *p, size_t *offset, size_t *length, size_t *extension) {
    if (p->kind != PL_TLS_CH)
        return -1;
    const uint8_t *d = p->pl;
    size_t n = p->pl_len, off = 43;
    /* Use offsets: never form pointers beyond the captured buffer. */
    if (n < off + 1 || n < 9) return -1;
    size_t record_end = 5u + be16(d + 3);
    if (record_end < n) n = record_end;
    size_t handshake_end = 9u + ((size_t)d[6] << 16 | (size_t)d[7] << 8 | d[8]);
    if (handshake_end < n) n = handshake_end;
    if (n < off + 1) return -1;
    size_t len = d[off++];
    if (len > n - off) return -1;
    off += len;
    if (n - off < 2) return -1;
    len = be16(d + off); off += 2;
    if (len > n - off) return -1;
    off += len;
    if (n - off < 1) return -1;
    len = d[off++];
    if (len > n - off) return -1;
    off += len;
    if (n - off < 2) return -1;
    len = be16(d + off); off += 2;
    if (len < n - off) n = off + len;
    while (n - off >= 4) {
        unsigned type = be16(d + off);
        len = be16(d + off + 2); off += 4;
        if (len > n - off) return -1;
        if (type == 0) {
            if (len < 5 || d[off + 2] != 0) return -1;
            size_t list = be16(d + off), name = be16(d + off + 3);
            if (list != len - 2 || name > len - 5) return -1;
            *offset = off + 5; *length = name; *extension = off - 4; return 0;
        }
        off += len;
    }
    return -1;
}

size_t pkt_sni(const struct pkt *p, char *out, size_t outsz) {
    size_t off, len, extension;
    if (pkt_tls_sni_span(p, &off, &len, &extension)) return 0;
    return put_name(p->pl + off, len, out, outsz);
}

size_t pkt_http_host(const struct pkt *p, char *out, size_t outsz) {
    if (p->kind != PL_HTTP_REQ)
        return 0;
    const uint8_t *d = p->pl, *end = p->pl + p->pl_len;
    for (const uint8_t *q = d; (size_t)(end - q) > 7; q++) {
        if (q[0] != '\n')
            continue;
        if (strncasecmp((const char *)q + 1, "host:", 5))
            continue;
        const uint8_t *s = q + 6;
        while (s < end && (*s == ' ' || *s == '\t'))
            s++;
        const uint8_t *e = s;
        while (e < end && *e != '\r' && *e != '\n' && *e != ':')
            e++;
        return put_name(s, (size_t)(e - s), out, outsz);
    }
    return 0;
}
