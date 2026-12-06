#ifndef STEER_DPI_BACKEND_H
#define STEER_DPI_BACKEND_H
#include "composer.h"
#include "pkt.h"
#define DPI_BACKEND_PACKET 4096u
#define DPI_BACKEND_BATCH 14u
struct dpi_generated { size_t length; _Alignas(8) uint8_t data[DPI_BACKEND_PACKET]; };
struct dpi_batch { unsigned count; bool drop_original; struct dpi_generated packets[DPI_BACKEND_BATCH]; };
struct dpi_raw { int ipv4, ipv6; uint32_t skip_mark, mark; bool mark_known; }; /* mark: метка, уже выставленная на сокетах */
/* Supported initially: native split/disorder, cloned TLS fake with fooling,
 * fake followed by split. No Lua/full nfqws2 dependency. */
bool dpi_backend_supported(const struct dpi_recipe *recipe, uint8_t proto);
/* Header-dependent applicability to the observed client, not the probe OS. */
bool dpi_backend_client_supported(const struct dpi_recipe *,const struct pkt *);
uint8_t dpi_backend_client_capabilities(const struct pkt *);
/* Build everything before emitting. 1=generated, 0=pass, -1=unsupported/error. */
int dpi_backend_build(const uint8_t *packet, size_t length, const struct dpi_recipe *recipe, struct dpi_batch *batch);
/* Split/disorder a continuation at an SNI marker verified by bounded reassembly. */
int dpi_backend_cut(const uint8_t *,size_t,const struct dpi_recipe *,size_t cut,size_t extension_cut,struct dpi_batch *);
/* In-window server-to-client RST for an explicitly failed, exact TCP flow. */
int dpi_backend_reset(const struct pkt *,const uint8_t client[16],uint16_t port,struct dpi_generated *);
int dpi_backend_hello(const uint8_t *,size_t,const struct dpi_recipe *,const uint8_t *record,size_t record_length,uint32_t sequence,size_t cut,size_t extension_cut,struct dpi_batch *);
int dpi_backend_record(const uint8_t *,size_t,const struct dpi_recipe *,const uint8_t *record,size_t record_length,uint32_t sequence,struct dpi_batch *);
/* Append a real TCP suffix without clearing the already-built record batch. */
int dpi_backend_append_tail(const uint8_t *,size_t,size_t offset,struct dpi_batch *);
/* Public checksum helper for controlled packet tests, input must parse as L3. */
int dpi_packet_checksums(uint8_t *packet, size_t length);
/* Одна сборка UDP-пакета, затем побайтовые копии; оригинал не заменяется. */
int dpi_udp_raw_repeat(const uint8_t *,const struct pkt *,const uint8_t *,size_t,unsigned,struct dpi_batch *);
int dpi_raw_open(struct dpi_raw *raw, uint32_t skip_mark, const char *interface);
void dpi_raw_close(struct dpi_raw *raw);
int dpi_raw_send(struct dpi_raw *raw, const struct dpi_batch *batch, uint32_t packet_mark);
/* Single client recovery packet follows routing, rather than the WAN binding. */
int dpi_raw_send_client(struct dpi_raw *raw, const struct dpi_batch *batch);
#endif
