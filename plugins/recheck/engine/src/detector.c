#include "detector.h"
#include <string.h>
#include <limits.h>
static uint64_t elapsed(uint64_t now, uint64_t then) { return now >= then ? now - then : 0; }
static uint64_t threshold(uint64_t floor, uint64_t rtt, unsigned factor) {
    uint64_t scaled = rtt > UINT64_MAX / factor ? UINT64_MAX : rtt * factor;
    return scaled > floor ? scaled : floor;
}
static void inc(uint16_t *v) { if (*v != UINT16_MAX) ++*v; }
void dpi_flow_init(struct dpi_flow *f, uint64_t now) {
    memset(f, 0, sizeof(*f)); f->first_ms = f->last_ms = now;
}
void dpi_observe(struct dpi_flow *f, const struct pkt *p, bool reply, uint64_t now) {
    if (now < f->last_ms) return; /* no unsigned-time underflow, no stale snapshots */
    f->last_ms = now;
    if (reply) {
        inc(&f->packets_in); f->last_in_ms = now;
        if (p->pl_len) {
            f->last_data_in_ms=now;
            f->server_payload = true;
            f->bytes_in += p->pl_len; /* observed bytes, not proof of unique transfer */
            f->last_payload = p->pl_len > UINT16_MAX ? UINT16_MAX : (uint16_t)p->pl_len;
        }
        if ((p->tcp_flags & (PKT_F_SYN | PKT_F_ACK)) == (PKT_F_SYN | PKT_F_ACK) && f->syn && !f->synack) {
            f->synack = true; f->synack_ttl = p->ttl; f->rtt_ms = elapsed(now, f->first_ms);
            f->server_base=p->seq+1;
        }
        if (p->tcp_flags & PKT_F_RST) f->rst_ttl = p->ttl;
    } else {
        if(f->synack&&(p->tcp_flags&PKT_F_ACK)){
            int32_t progress=(int32_t)(p->ack-f->server_base);
            if(progress>0&&(uint32_t)progress<=4u*1024*1024&&(uint32_t)progress>f->acked_in)
                f->acked_in=(uint32_t)progress;
        }
        f->client_window_open = p->win > 0;
        if ((p->tcp_flags & (PKT_F_SYN | PKT_F_ACK)) == PKT_F_SYN) { f->syn = true; inc(&f->syn_tx); }
        if (p->kind == PL_TLS_CH && !f->hello) { f->hello = true; f->hello_ms = now; }
        if (p->kind == PL_QUIC_INIT) { f->quic = true; inc(&f->quic_tx); }
        if (p->proto == 6 && p->pl_len) {
            uint32_t end = p->seq + (uint32_t)p->pl_len;
            /* Completely retransmitted range, not ACK-only packets or fresh CH tail. */
            if (f->have_seq && (int32_t)(end - f->seq_end) <= 0) inc(&f->data_retx);
            if (!f->have_seq || (int32_t)(end - f->seq_end) > 0) f->seq_end = end;
            f->have_seq = true;
            if (f->server_payload) f->demand = true;
        }
    }
    if (p->tcp_flags & (PKT_F_FIN | PKT_F_RST)) f->closed = true;
}
enum dpi_signal dpi_detect(struct dpi_flow *f, const struct dpi_detector_config *c, uint64_t now) {
    if (f->emitted || now < f->last_ms || now < f->first_ms) return DPI_NONE;
    enum dpi_signal signal = DPI_NONE;
    if (f->rst_ttl && !f->synack && f->syn) signal = DPI_SYN_RST;
    else if (f->rst_ttl && f->hello && !f->server_payload && f->synack_ttl &&
             f->rst_ttl != f->synack_ttl) signal = DPI_TLS_RST;
    else if (!f->closed) {
        if (f->syn && !f->synack && !f->packets_in && f->syn_tx >= 2 &&
            elapsed(now, f->first_ms) >= c->syn_ms) signal = DPI_SYN_SILENT;
        else if (f->hello && f->synack && !f->server_payload && f->data_retx >= 1 &&
                 elapsed(now, f->hello_ms) >= threshold(c->tls_ms, f->rtt_ms, 6)) signal = DPI_TLS_SILENT;
        /* No RTT is known before the first reply. A lone Initial waits for
         * the RFC 9002 initial PTO; a client retransmit confirms earlier. */
        else if (f->quic && !f->packets_in &&
                 ((f->quic_tx >= 2 && elapsed(now, f->first_ms) >= c->quic_ms) ||
                  (f->quic_tx >= 1 && elapsed(now, f->first_ms) >= threshold(DPI_QUIC_PTO_MS, c->quic_ms, 2))))
            signal = DPI_QUIC_SILENT;
        else if (c->freeze_packets_min && !f->observation_gap && f->synack && f->demand && f->server_payload &&
                 f->client_window_open && f->packets_in >= c->freeze_packets_min &&
                 f->packets_in <= c->freeze_packets_max && f->last_payload >= c->full_payload_min &&
                 (!c->freeze_bytes_min||(f->acked_in>=c->freeze_bytes_min&&f->acked_in<=c->freeze_bytes_max))&&
                 elapsed(now, f->last_data_in_ms) >= threshold(c->freeze_ms, f->rtt_ms, 4)) signal = DPI_FREEZE;
    }
    if (signal != DPI_NONE) f->emitted = true;
    return signal; /* suspicion only: never widen to ASN or reset user flow */
}
const char *dpi_signal_name(enum dpi_signal signal) {
    static const char *names[] = {"none", "syn-silent", "syn-rst", "tls-silent", "tls-rst", "quic-silent", "freeze"};
    return (unsigned)signal < sizeof(names) / sizeof(*names) ? names[signal] : "unknown";
}
