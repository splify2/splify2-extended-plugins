#ifndef RECHECK_QUIC_CRYPTO_H
#define RECHECK_QUIC_CRYPTO_H
#include "quic_wire.h"
struct dpi_quic_keys {
    uint8_t key[16], iv[12], hp[16];
};
#define DPI_QUIC_HEADER_MAX 1024u
struct dpi_quic_open {
    struct dpi_quic_header wire;
    uint64_t packet_number;
    unsigned pn_length;
    size_t header_length, plain_length;
    uint8_t header[DPI_QUIC_HEADER_MAX], plain[DPI_QUIC_PACKET_MAX];
};
/* С кэшем по (версия, роль, DCID): пакеты одного соединения делят вывод. */
int dpi_quic_keys(uint32_t, const uint8_t *dcid, size_t, bool server, struct dpi_quic_keys *);
/* Без кэша: для одноразового случайного CID, который кэш только засорил бы. */
int dpi_quic_keys_fresh(uint32_t, const uint8_t *dcid, size_t, bool server, struct dpi_quic_keys *);
/* RFC packet-number reconstruction around the caller's expected PN. */
int dpi_quic_open(const uint8_t *, size_t, const struct dpi_quic_keys *, uint64_t expected,
                  struct dpi_quic_open *);
int dpi_quic_retry(const uint8_t *, size_t, const uint8_t *original_dcid, size_t);
int dpi_quic_seal(const struct dpi_quic_open *, const struct dpi_quic_keys *, const uint8_t *,
                  size_t, uint8_t *, size_t, size_t *);
#endif
