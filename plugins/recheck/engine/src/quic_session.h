#ifndef RECHECK_QUIC_SESSION_H
#define RECHECK_QUIC_SESSION_H
#include "pkt.h"
#include "quic_crypto.h"
#include "table.h"
#define DPI_QUIC_SESSIONS 128u
#define DPI_QUIC_REASSEMBLIES 16u
#define DPI_QUIC_HELLO 4096u
struct dpi_quic_session {
    bool used, server_initial, retry;
    uint8_t dcid_len, client_cid_len, peer_cid_len, tries;
    uint32_t generation, version;
    uint64_t owner, flow_id, updated, client_expected, server_expected;
    uint8_t dcid[20], client_cid[20], peer_cid[20];
    struct dpi_quic_keys client_keys;
    char host[254];
    uint16_t cut;
};
struct dpi_quic_reassembly {
    uint32_t generation;
    uint16_t session, prefix;
    uint64_t updated;
    uint8_t present[DPI_QUIC_HELLO / 8], bytes[DPI_QUIC_HELLO + 5];
};
struct dpi_quic_sessions {
    struct dpi_tag_table cids, flows;
    struct dpi_quic_session sessions[DPI_QUIC_SESSIONS];
    struct dpi_quic_reassembly reassembly[DPI_QUIC_REASSEMBLIES];
    struct dpi_quic_open opened;
    uint32_t serial;
    unsigned decrypt_tokens;
    uint64_t token_ms;
    bool token_started;
    uint64_t decrypted, rejected, evicted;
};
struct dpi_quic_name {
    struct dpi_quic_session *session;
    const struct dpi_quic_open *opened;
    const char *host;
    size_t cut;
    bool initial, correlated_reply, authenticated_initial;
};
/* owner identifies the original LAN client, not a NAT address. */
int dpi_quic_feed(struct dpi_quic_sessions *, uint64_t owner, uint64_t flow_id, const struct pkt *,
                  bool reply, uint64_t now, struct dpi_quic_name *);
void dpi_quic_forget(struct dpi_quic_sessions *, uint64_t now);
#endif
