/* Разбор пакета, который отдала очередь: IPv4/IPv6, TCP/UDP и ровно то из полезной нагрузки, что
 * нужно детектору, — SNI из TLS ClientHello, «это ServerHello/Alert», «это QUIC Initial». Ничего не
 * копирует: все указатели смотрят в буфер пакета, и живут они, пока жив буфер.
 *
 * Чего здесь НЕТ: сборки TCP-потока. ClientHello, разрезанный на два сегмента, разбирается только
 * в части, что пришла первой; SNI в таком случае может не найтись, и это честное «не знаю», а не
 * ошибка (pkt_sni вернёт 0). Сборка ради редкого случая стоила бы памяти на каждое соединение. */
#ifndef DPI_PKT_H
#define DPI_PKT_H
#include <stdint.h>
#include <stddef.h>

#define PKT_F_SYN 0x02
#define PKT_F_RST 0x04
#define PKT_F_FIN 0x01
#define PKT_F_ACK 0x10
#define PKT_TCP_OPTIONS_VALID 1u
#define PKT_TCP_TIMESTAMP 2u
#define PKT_TCP_MD5 4u

/* Что лежит в полезной нагрузке — на взгляд детектора. */
enum pl_kind {
    PL_NONE = 0,     /* пусто */
    PL_OTHER,        /* что-то, детектору не интересное */
    PL_TLS_CH,       /* TLS ClientHello (handshake type 1) */
    PL_TLS_SH,       /* TLS ServerHello (handshake type 2) */
    PL_TLS_ALERT,    /* TLS Alert (content type 21) */
    PL_TLS_DATA,     /* прочие записи TLS: CCS, appdata, остальной handshake */
    PL_HTTP_REQ,     /* GET/POST/HEAD ... — открытый HTTP */
    PL_QUIC_INIT,    /* QUIC long header, Initial */
};

struct pkt {
    uint8_t  family;           /* 4 или 6 */
    uint8_t  proto;            /* 6 TCP, 17 UDP */
    uint8_t  ttl;              /* TTL / hop limit как пришёл */
    uint16_t ipid;             /* IPv4 ID (у v6 — 0) */
    uint8_t  src[16], dst[16]; /* адреса в порядке сети; у v4 — первые 4 байта */
    uint16_t sport, dport;     /* в порядке хоста */
    uint8_t  tcp_flags;
    uint32_t seq, ack;         /* в порядке хоста */
    uint16_t win;
    uint8_t tcp_header_len,tcp_options; /* copied capabilities, no packet pointers */
    const uint8_t *pl;         /* полезная нагрузка */
    size_t   pl_len;
    enum pl_kind kind;
};

/* Разобрать пакет L3 (как его даёт NFQUEUE: без L2). 0 — разобран, -1 — не наш (не TCP/UDP,
 * обрезан, фрагмент требует сборки). */
int pkt_parse(const uint8_t *b, size_t n, struct pkt *p);
/* Captured L3/L4 headers only. pl is NULL; pl_len is the declared payload
 * size for transport accounting, never a readable payload span. */
int pkt_parse_headers(const uint8_t *b,size_t n,struct pkt *p);

/* SNI из ClientHello в полезной нагрузке p (p->kind == PL_TLS_CH) — в out, с завершающим нулём,
 * в нижнем регистре. Возврат — длина имени, 0 — расширения server_name нет или оно не уместилось
 * в первый сегмент. */
size_t pkt_sni(const struct pkt *p, char *out, size_t outsz);

/* SNI byte range within a TLS record; used by native modification markers. */
int pkt_tls_sni_span(const struct pkt *p, size_t *offset, size_t *length, size_t *extension);

/* Host: из открытого HTTP-запроса — так же, в out. */
size_t pkt_http_host(const struct pkt *p, char *out, size_t outsz);

#endif
