#ifndef STEER_DPI_PROBE_H
#define STEER_DPI_PROBE_H
#include "picker.h"
#include "pkt.h"
#include "h3.h"
#include "udp.h"
#include <poll.h>
#include <openssl/ssl.h>
#define DPI_PROBE_HEADERS 8192u
enum dpi_probe_stage { DPI_PROBE_UNUSED, DPI_PROBE_CONNECT, DPI_PROBE_TLS, DPI_PROBE_WRITE, DPI_PROBE_READ, DPI_PROBE_STUN };
struct dpi_probe {
    int fd;
    SSL *tls;
    SSL *control,*stream,*remote[3];
    size_t control_sent;
    unsigned remote_count;
    bool request_fin,reply_correlated,certificate_verified;
    struct dpi_h3 h3;
    enum dpi_probe_stage stage;
    enum dpi_probe_failure failure;
    struct dpi_leg leg;
    uint16_t local_port;
    uint8_t local_address[16];
    short events;
    uint64_t last_body_ms,handshake_ms;
    bool headers_done, length_known, modification_applied, progress_reported;
    bool chunked,chunk_done;
    unsigned status;
    bool sample_prefix;
    unsigned sample_wire; /* only for the bounded background HTTPS sampler */
    unsigned chunk_state,trailer_bytes;
    uint64_t chunk_left;
    size_t chunk_line_length;
    char chunk_line[128];
    uint64_t body_bytes, content_length;
    size_t request_length, request_sent, header_length;
    char request[768], header[DPI_PROBE_HEADERS];
};
struct dpi_probe_resource { char host[254],path[256];uint16_t port; };
struct dpi_probes {
    bool sample; /* bounded public GET / for a background sweep */
    unsigned sample_body_limit; /* TCP only: nonzero selects a plain GET and custom prefix cap */
    SSL_CTX *tls,*quic;
    struct dpi_probe legs[DPI_MAX_LEGS];
    struct dpi_probe_resource resources[4];unsigned resource_count;
};
typedef void (*dpi_probe_fn)(void *, const struct dpi_leg *, const struct dpi_probe_result *, bool final, uint64_t now);
int dpi_probes_init(struct dpi_probes *probes, const char *ca_file);
/* Operator-provided HTTPS resource, exact authority, bounded idempotent GET.
 * No user request, cookies, credentials or redirect destinations are copied. */
int dpi_probe_resource_add(struct dpi_probes *,const char *url);
/* NULL — только проверка рукопожатия, без GET. */
const char *dpi_probe_path(const struct dpi_probes *,const struct dpi_target *);
bool dpi_probe_resource_known(const struct dpi_probes *,const struct dpi_target *);
void dpi_probes_close(struct dpi_probes *probes);
int dpi_probe_start(struct dpi_probes *probes, const struct dpi_leg *leg, const char *interface, uint32_t mark);
/* Bounded framing decoder, also used by parser tests. */
int dpi_probe_body(struct dpi_probe *,const uint8_t *,size_t);
/* Call even without readiness to enforce absolute deadlines. */
void dpi_probe_step(struct dpi_probes *probes, unsigned index, short revents, uint64_t now, dpi_probe_fn fn, void *context);
void dpi_probe_cancel(struct dpi_probes *probes, unsigned index);
int dpi_probes_timeout(const struct dpi_probes *,int maximum_ms);
/* Matches the complete probe socket tuple, not all traffic to a target. */
void dpi_probe_applied(struct dpi_probes *probes, const struct pkt *packet);
const struct dpi_recipe *dpi_probe_recipe(const struct dpi_probes *probes, const struct pkt *packet);
#endif
