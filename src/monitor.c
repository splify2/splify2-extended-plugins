#include "monitor.h"
#include <stdlib.h>
#include <string.h>
void dpi_monitor_init(struct dpi_monitor *m, uint32_t epoch) {
    memset(m, 0, sizeof(*m)); m->path_epoch = epoch;
    /* Warm-path shadow thresholds, not established precision claims. */
    m->config = (struct dpi_detector_config){.syn_ms=500, .tls_ms=400, .quic_ms=400,
        .freeze_ms=600, .full_payload_min=1200}; /* freeze disabled until path calibrated;
        * 600 ms stays above one backed-off Linux RTO (2 x 200 ms) after a tail loss. */
}
void dpi_monitor_free(struct dpi_monitor *m) {
    for(uint32_t i=0;i<m->count;++i)free(m->list[i]);
    for(struct dpi_slot *s=m->spare,*next;s;s=next){next=s->free_next;free(s);}
    free(m->list);free(m->table);
    struct dpi_detector_config config=m->config;uint32_t epoch=m->path_epoch;
    memset(m,0,sizeof(*m));m->config=config;m->path_epoch=epoch;
}
static unsigned home(const struct dpi_monitor *m,uint64_t id) {
    return (unsigned)((id ^ (id >> 32)) * UINT64_C(11400714819323198485) >> 16) & (m->table_size - 1);
}
static struct dpi_slot *find(struct dpi_monitor *m,uint64_t id) {
    if(!m->table_size)return NULL;
    for(unsigned i=home(m,id);m->table[i];i=(i+1)&(m->table_size-1))if(m->table[i]->id==id)return m->table[i];
    return NULL;
}
static void table_put(struct dpi_monitor *m,struct dpi_slot *s) {
    unsigned i=home(m,s->id);while(m->table[i])i=(i+1)&(m->table_size-1);m->table[i]=s;
}
static bool table_grow(struct dpi_monitor *m) {
    uint32_t size=m->table_size?m->table_size*2:1024;
    struct dpi_slot **table=calloc(size,sizeof(*table));if(!table)return false;
    free(m->table);m->table=table;m->table_size=size;
    for(uint32_t i=0;i<m->count;++i)table_put(m,m->list[i]);
    return true;
}
/* Удаление из открытой адресации сдвигом назад: без надгробий, поиск не деградирует. */
static void table_del(struct dpi_monitor *m,const struct dpi_slot *s) {
    unsigned mask=m->table_size-1,i=home(m,s->id);
    while(m->table[i]!=s)i=(i+1)&mask;
    for(unsigned j=i;;){
        j=(j+1)&mask;if(!m->table[j])break;
        unsigned k=home(m,m->table[j]->id);
        if(i<=j?(i<k&&k<=j):(i<k||k<=j))continue;
        m->table[i]=m->table[j];i=j;
    }
    m->table[i]=NULL;
}
static void remove_slot(struct dpi_monitor *m,struct dpi_slot *s) {
    table_del(m,s);
    struct dpi_slot *last=m->list[--m->count];m->list[s->pos]=last;last->pos=s->pos;
    s->used=false;s->free_next=m->spare;m->spare=s;
}
static struct dpi_slot *slot(struct dpi_monitor *m, uint64_t id, uint64_t now) {
    struct dpi_slot *s=find(m,id);if(s)return s;
    if(m->count>=DPI_FLOW_MAX){++m->refused;return NULL;}
    if(m->count*2>=m->table_size&&!table_grow(m)){++m->refused;return NULL;}
    if(m->count==m->list_capacity){
        uint32_t capacity=m->list_capacity?m->list_capacity*2:1024;
        struct dpi_slot **list=realloc(m->list,capacity*sizeof(*list));if(!list){++m->refused;return NULL;}
        m->list=list;m->list_capacity=capacity;
    }
    s=m->spare;if(s)m->spare=s->free_next;else if(!(s=malloc(sizeof(*s)))){++m->refused;return NULL;}
    memset(s, 0, sizeof(*s)); s->used = true; s->id = id;
    dpi_flow_init(&s->flow, now); s->target.path_epoch = m->path_epoch;
    s->pos=m->count;m->list[m->count++]=s;table_put(m,s);
    return s;
}
static void emit(struct dpi_monitor *m, struct dpi_slot *s, uint64_t now, dpi_event_fn event, void *ctx) {
    if(s->target.proto==17&&!s->target.host[0])return;
    enum dpi_signal signal = dpi_detect(&s->flow, &m->config, now);
    if (signal != DPI_NONE && event) event(ctx, s->id, &s->target, signal,
        signal==DPI_FREEZE?s->flow.last_data_in_ms:s->flow.first_ms, now);
}
void dpi_monitor_name(struct dpi_monitor *m,uint64_t id,const char *host) {
    size_t n=strlen(host);if(!n||n>=sizeof(((struct dpi_slot *)0)->target.host))return;
    struct dpi_slot *s=find(m,id);if(s&&!s->target.host[0])memcpy(s->target.host,host,n+1);
}
void dpi_monitor_variant(struct dpi_monitor *m,uint64_t id,uint8_t variant) {struct dpi_slot *s=find(m,id);if(s)s->target.variant=variant;}
void dpi_monitor_tls(struct dpi_monitor *m,uint64_t id) {struct dpi_slot *s=find(m,id);if(s)s->flow.client_tls=true;}
const struct dpi_target *dpi_monitor_target(struct dpi_monitor *m,uint64_t id){struct dpi_slot *s=find(m,id);return s?&s->target:NULL;}
uint32_t dpi_monitor_volume_bytes(struct dpi_monitor *m,uint64_t id,bool reply){
    struct dpi_slot *s=find(m,id);return s?s->flow.volume[reply].acked:0;
}
void dpi_monitor_counter(struct dpi_monitor *m,uint64_t id,bool reply,uint64_t packets){
    struct dpi_slot *s=find(m,id);
    if(!s)return;
    uint16_t seen=reply?s->flow.packets_in:s->flow.packets_out;
    if(packets>(uint64_t)seen+1){
        if(reply)s->flow.observation_gap=true;
        else s->flow.original_gap=true;
    }
}
int dpi_monitor_headers(struct dpi_monitor *m,uint64_t id,bool reply,const struct pkt *p,uint64_t now,dpi_event_fn event,void *ctx){
    struct dpi_slot *s=find(m,id);if(!s)return 0;
    if(p->pl||p->proto!=6||p->kind==PL_TLS_CH||p->kind==PL_HTTP_REQ||now<s->flow.last_ms)return -1;
    dpi_observe(&s->flow,p,reply,now);emit(m,s,now,event,ctx);return 1;
}
int dpi_monitor_packet(struct dpi_monitor *m, uint64_t id, bool reply,
                       const uint8_t *packet, size_t length, uint64_t now,
                       dpi_event_fn event, void *ctx) {
    struct pkt p;
    if (pkt_parse(packet, length, &p)) { ++m->invalid_packets; return -1; }
    struct dpi_slot *s = slot(m, id, now);
    if (!s || now < s->flow.last_ms) return -1;
    if (!s->target.family) {
        s->target.family = p.family; s->target.proto = p.proto;
        memcpy(s->target.address, reply ? p.src : p.dst, 16);
        s->target.port = reply ? p.sport : p.dport;
    }
    if (!reply && !s->target.host[0]) {
        if (p.kind == PL_TLS_CH) pkt_sni(&p, s->target.host, sizeof(s->target.host));
        else if (p.kind == PL_HTTP_REQ) pkt_http_host(&p, s->target.host, sizeof(s->target.host));
    }
    if(!reply&&p.kind==PL_TLS_CH)s->flow.client_tls=true;
    s->flow.tcp_1620=m->config.tcp_1620;
    dpi_observe(&s->flow, &p, reply, now); emit(m, s, now, event, ctx); return 0;
}
void dpi_monitor_tick(struct dpi_monitor *m, uint64_t now, dpi_event_fn event, void *ctx) {
    /* Обход только живых потоков; освобождённое место занимает последний из списка. */
    for (uint32_t i = 0; i < m->count;) {
        struct dpi_slot *s = m->list[i];
        if (now < s->flow.last_ms) { ++i; continue; }
        emit(m, s, now, event, ctx);
        if (s->flow.closed || now - s->flow.last_ms >= DPI_FLOW_TTL_MS) { remove_slot(m, s); continue; }
        ++i;
    }
}
