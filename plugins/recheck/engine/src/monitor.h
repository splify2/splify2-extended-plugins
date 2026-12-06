#ifndef STEER_DPI_MONITOR_H
#define STEER_DPI_MONITOR_H
#include "detector.h"
#include "picker.h"
/* Потоки живут в таблице, которая растёт по требованию; активный поток не
 * вытесняется. Предел назван числом: при 262144 живых потоках новый не
 * принимается и считается в refused. */
#define DPI_FLOW_MAX 262144u
#define DPI_FLOW_TTL_MS 30000u
struct dpi_slot { uint64_t id; bool used; struct dpi_flow flow; struct dpi_target target; uint32_t pos; struct dpi_slot *free_next; };
struct dpi_monitor {
    struct dpi_slot **list;  /* плотный список живых потоков: опрос идёт по нему */
    struct dpi_slot **table; /* открытая адресация по идентификатору потока */
    struct dpi_slot *spare;  /* освобождённые записи: новый поток без malloc */
    uint32_t count, list_capacity, table_size;
    struct dpi_detector_config config;
    uint32_t path_epoch;
    uint64_t refused, invalid_packets;
};
void dpi_monitor_free(struct dpi_monitor *m);
typedef void (*dpi_event_fn)(void *, uint64_t flow_id, const struct dpi_target *, enum dpi_signal, uint64_t started_ms, uint64_t now_ms);
void dpi_monitor_init(struct dpi_monitor *m, uint32_t path_epoch);
void dpi_monitor_name(struct dpi_monitor *, uint64_t id, const char *host);
void dpi_monitor_variant(struct dpi_monitor *,uint64_t id,uint8_t variant);
void dpi_monitor_tls(struct dpi_monitor *,uint64_t id);
const struct dpi_target *dpi_monitor_target(struct dpi_monitor *,uint64_t id);
uint32_t dpi_monitor_volume_bytes(struct dpi_monitor *,uint64_t id,bool reply);
void dpi_monitor_counter(struct dpi_monitor *,uint64_t id,bool reply,uint64_t packets);
/* Metadata never creates new flows or reads payload. */
int dpi_monitor_headers(struct dpi_monitor *,uint64_t id,bool reply,const struct pkt *,uint64_t,dpi_event_fn,void *);
/* id+direction must come from conntrack adapter. Infrastructure, tunnelled,
 * probe-marked and excluded traffic must be filtered by adapter first. */
int dpi_monitor_packet(struct dpi_monitor *m, uint64_t id, bool reply,
                       const uint8_t *packet, size_t length, uint64_t now,
                       dpi_event_fn event, void *ctx);
void dpi_monitor_tick(struct dpi_monitor *m, uint64_t now, dpi_event_fn event, void *ctx);
#endif
