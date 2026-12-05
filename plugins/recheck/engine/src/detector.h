#ifndef STEER_DPI_DETECTOR_H
#define STEER_DPI_DETECTOR_H
#include "pkt.h"
#include <stdbool.h>
/* All times are monotonic milliseconds. The caller owns flow lifetime and
 * supplies client/server direction from conntrack, never from port guesses. */
enum dpi_signal { DPI_NONE, DPI_SYN_SILENT, DPI_SYN_RST, DPI_TLS_SILENT,
                  DPI_TLS_RST, DPI_QUIC_SILENT, DPI_FREEZE };
#define DPI_QUIC_PTO_MS 1000u
struct dpi_detector_config {
    uint32_t syn_ms, tls_ms, quic_ms, freeze_ms;
    uint16_t freeze_packets_min, freeze_packets_max, full_payload_min;
    uint32_t freeze_bytes_min,freeze_bytes_max;
};
struct dpi_flow {
    uint64_t first_ms, last_ms, hello_ms, last_in_ms, rtt_ms;
    uint64_t bytes_in;
    uint64_t last_data_in_ms;
    uint32_t server_base,acked_in;
    uint32_t seq_end;
    uint16_t syn_tx, quic_tx, data_retx, packets_in, last_payload;
    uint8_t synack_ttl, rst_ttl;
    bool syn, synack, hello, quic, server_payload, closed, emitted;
    bool have_seq, client_window_open, demand,observation_gap;
};
void dpi_flow_init(struct dpi_flow *f, uint64_t now);
void dpi_observe(struct dpi_flow *f, const struct pkt *p, bool reply, uint64_t now);
enum dpi_signal dpi_detect(struct dpi_flow *f, const struct dpi_detector_config *c, uint64_t now);
const char *dpi_signal_name(enum dpi_signal signal);
#endif
