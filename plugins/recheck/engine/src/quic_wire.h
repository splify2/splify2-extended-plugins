#ifndef RECHECK_QUIC_WIRE_H
#define RECHECK_QUIC_WIRE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#define DPI_QUIC_CID_MAX 20u
#define DPI_QUIC_PACKET_MAX 4096u
#define DPI_QUIC_V1 1u
#define DPI_QUIC_V2 0x6b3343cfu
enum dpi_quic_type {
    DPI_QUIC_INITIAL,
    DPI_QUIC_0RTT,
    DPI_QUIC_HANDSHAKE,
    DPI_QUIC_RETRY,
    DPI_QUIC_VERSION_NEGOTIATION,
    DPI_QUIC_SHORT
};
struct dpi_quic_header {
    uint32_t version;
    enum dpi_quic_type type;
    uint8_t dcid[DPI_QUIC_CID_MAX], scid[DPI_QUIC_CID_MAX], dcid_len, scid_len;
    size_t length_offset, length_width, pn_offset, packet_length;
    size_t token_offset, token_length;
};
/* Pure bounded wire helpers; no allocation or cryptographic dependency. */
int dpi_quic_varint(const uint8_t *, size_t, uint64_t *, size_t *);
size_t dpi_quic_varint_write(uint8_t *, size_t, uint64_t, unsigned width);
int dpi_quic_header(const uint8_t *, size_t, struct dpi_quic_header *);
/* Enumerate Initial frames, rejecting types forbidden/unsupported in Initial.
 * CRYPTO spans reference authenticated plaintext, never unauthenticated bytes. */
#define DPI_QUIC_CRYPTO_FRAMES 16u
struct dpi_quic_crypto_span {
    uint64_t offset;
    size_t frame, header, data, length;
};
int dpi_quic_frames(const uint8_t *, size_t, struct dpi_quic_crypto_span *, unsigned *,
                    size_t *padding);
#endif
