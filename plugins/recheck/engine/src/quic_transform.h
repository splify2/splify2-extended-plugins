#ifndef RECHECK_QUIC_TRANSFORM_H
#define RECHECK_QUIC_TRANSFORM_H
#include "backend.h"
#include "quic_crypto.h"
/* Replaces one authenticated Initial, preserving PN, CRYPTO offsets and any
 * coalesced 0-RTT/Handshake bytes. No application stream replay. */
int dpi_quic_reframe(const struct dpi_quic_open *, size_t absolute_cut, bool disorder, uint8_t *,
                     size_t, size_t *);
int dpi_quic_backend(const uint8_t *, size_t, const struct dpi_recipe *,
                     const struct dpi_quic_open *, const struct dpi_quic_keys *, size_t cut,
                     struct dpi_batch *);
/* Independent QUIC fakes, optionally preceded by STUN fakes, on a recognized
 * STUN/discovery request's tuple.
 * Does not transform or replay the request and rejects opaque UDP. */
int dpi_udp_quic_fake(const uint8_t *, size_t, const struct dpi_recipe *, struct dpi_batch *);
#endif
