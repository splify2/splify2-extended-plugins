#ifndef STEER_DPI_DETECTOR_H
#define STEER_DPI_DETECTOR_H
#include "pkt.h"
#include <stdbool.h>
/* All times are monotonic milliseconds. The caller owns flow lifetime and
 * supplies client/server direction from conntrack, never from port guesses. */
enum dpi_signal { DPI_NONE, DPI_SYN_SILENT, DPI_SYN_RST, DPI_TLS_SILENT,
                  DPI_TLS_RST, DPI_QUIC_SILENT, DPI_FREEZE, DPI_TCP_1620, DPI_TCP_1620_UPLOAD,
                  DPI_TCP_1620_CHECK };
#define DPI_QUIC_PTO_MS 1000u
#define DPI_TCP_1620_MIN (14u * 1024u)
#define DPI_TCP_1620_MAX (24u * 1024u)
#define DPI_TCP_1620_IDLE_MS 2000u
struct dpi_detector_config {
    uint32_t syn_ms, tls_ms, quic_ms, freeze_ms;
    uint16_t freeze_packets_min, freeze_packets_max, full_payload_min;
    uint32_t freeze_bytes_min,freeze_bytes_max;
    bool tcp_1620, tcp_1620_check;
};
struct dpi_tcp_progress {
    uint64_t progress_ms;
    uint32_t base, acked, high, last_seq, last_end;
    uint8_t repeats;
    bool open;
};
struct dpi_flow {
    uint64_t first_ms, last_ms, hello_ms, last_in_ms, rtt_ms;
    uint64_t bytes_in;
    uint64_t last_data_in_ms;
    uint32_t server_base,acked_in;
    uint32_t seq_end;
    struct dpi_tcp_progress volume[2]; /* original, reply; relative to SYN */
    uint16_t syn_tx, quic_tx, data_retx, packets_in, packets_out, last_payload;
    uint8_t synack_ttl, rst_ttl;
    bool syn, synack, hello, quic, server_payload, closed, emitted;
    bool have_seq, client_window_open, demand,observation_gap,original_gap,client_tls,tcp_1620;
    bool volume_checked;
};
void dpi_flow_init(struct dpi_flow *f, uint64_t now);
void dpi_observe(struct dpi_flow *f, const struct pkt *p, bool reply, uint64_t now);
enum dpi_signal dpi_detect(struct dpi_flow *f, const struct dpi_detector_config *c, uint64_t now);
const char *dpi_signal_name(enum dpi_signal signal);
#endif
