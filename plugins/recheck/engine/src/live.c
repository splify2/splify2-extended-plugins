#define _GNU_SOURCE
#include "backend.h"
#include "bgpick.h"
#include "hello.h"
#include "monitor.h"
#include "migration.h"
#include "nfqueue.h"
#include "probe.h"
#include "quic_session.h"
#include "quic_transform.h"
#include "udp.h"
#include "state.h"
#include "path.h"
#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nf_conntrack_common.h>
#include <linux/netfilter/nfnetlink_queue.h>
#include <poll.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
struct stalled {
    bool used,failed;
    uint64_t id,updated,started;
    struct pkt packet;
    struct dpi_target target;
    uint8_t client[16];
    uint16_t port;
};
struct initial_saved {
    bool used,failed,migrating;
    uint64_t id,updated,started;
    struct dpi_ct_snapshot ct;
    struct dpi_recipe recovery_recipe;
    uint16_t session;
    uint32_t generation,mark;
    struct dpi_target target;
    size_t length;
    unsigned count;
    uint16_t lengths[3];
    uint8_t bytes[DPI_BACKEND_PACKET];
};
struct udp_saved {
    bool used,cached_sent,trial,prior_trial,class_trial;
    uint64_t id,started,sent,deadline;
    uint16_t flow;
    uint32_t generation,mark;
    struct dpi_target target;
    struct dpi_recipe recipe;
    struct dpi_recipe class_recipe;
    uint32_t observation_generation;
    unsigned next;
    size_t length;
    uint8_t bytes[1200];
};
struct held_packet { struct dpi_nfq_packet q; uint8_t bytes[DPI_BACKEND_PACKET]; };
struct udp_trial_hint { bool used;struct dpi_target target;uint64_t expires,last;unsigned next; };
struct held_hello {
    uint64_t id,started;unsigned count;bool quic;
    uint32_t first_seq;unsigned first_record,continuations;
    uint64_t received,overruns;
    uint16_t session;uint32_t generation;struct dpi_target target;
    struct held_packet packets[3];
};
enum tcp_hello_phase { TCP_HELLO_HELD, TCP_HELLO_TIMEOUT, TCP_HELLO_PREFIX, TCP_HELLO_RELEASED };
struct tcp_hello_trace {
    bool used;
    enum tcp_hello_phase phase;
    uint64_t id,started;
    uint32_t seq;
    size_t prefix,record;
};
/* User TCP flows whose ClientHello carried a cached winner. A server reply
 * on such a flow is the evidence the probe stands in for. */
struct applied { uint64_t id,at;uint32_t recipe;bool used,tentative,family;struct dpi_target target; };
/* Рабочие пулы живого процесса. Это память в BSS, а не предел логики: раньше
 * 2/16/8/4/8/8 мест вытесняли активные потоки при двух-трёх одновременных
 * соединениях. Размеры названы числами и соответствуют десяткам потоков. */
#define LIVE_HELD 16u
#define LIVE_APPLIED 128u
#define LIVE_STALLED 64u
#define LIVE_INITIALS 64u
#define LIVE_UDP_SAVED 64u
#define LIVE_UDP_HINTS 64u
struct live {
    struct held_hello held[LIVE_HELD];
    struct tcp_hello_trace tcp_trace[DPI_HELLO_SLOTS];
    struct applied applied[LIVE_APPLIED];
    uint64_t applied_ids[LIVE_APPLIED]; /* плотные идентификаторы: поиск ответа без обхода крупных записей */
    struct stalled stalled[LIVE_STALLED];
    struct dpi_hellos hellos;
    struct dpi_quic_sessions quic;
    struct initial_saved initials[LIVE_INITIALS];
    struct dpi_migrations migrations;
    struct dpi_udp_flows udp;
    struct udp_saved udp_saved[LIVE_UDP_SAVED];
    struct udp_trial_hint udp_hints[LIVE_UDP_HINTS];
    uint64_t discovery_trial_ms[2];
    struct dpi_monitor monitor;
    struct dpi_picker picker;
    struct dpi_probes probes;
    struct bgpick bg;
    struct {uint64_t id,host,until;unsigned group;uint64_t generation;} bg_flows[128];
    struct dpi_nfqueue queue;
    struct dpi_nfqueue watch;
    struct dpi_raw raw;
    struct dpi_batch batch;
    const char *interface, *state;
    const char *path_file;
    const char *pid_file;
    struct dpi_path path;
    bool state_dirty;
    uint64_t state_next_ms,state_due_ms;
    uint32_t probe_mark,probe_route_mark;
    uint32_t trace_budget;
    bool learn, job, baseline, winner, preflight,bulk,volume,watch_active,escalated,warm_timeout;
    uint32_t volume_unseen_bytes; /* emit a silent-tail signal only after a failed contrast control */
    bool predict_off; /* STEER_DPI_NO_PREDICT: порядок проб без предсказания, для замеров до/после */
    bool verify; /* идущая работа — фоновая проверка рецепта семьи, а не поиск после отказа */
    uint64_t family_flow; /* поток, которому выдана первая проба из семьи */
    struct dpi_target target;
    struct pkt client_packet;
    bool client_known;
    struct dpi_probe_result direct; /* Только текущая работа: одна точная цель и неизменный ресурс. */
    struct dpi_probe_result bulk_proof;
    uint64_t bulk_symptom_ms;
    struct dpi_recipe bulk_known;
    uint64_t bulk_ready_ms;
    uint32_t bulk_ready;
    bool bulk_known_done;
    struct dpi_recipe candidates[DPI_MAX_CANDIDATES];
    unsigned count,next;
    uint16_t failed_tcp; /* exact isolated shapes, this search episode only */
    uint8_t failed_fooling;
    uint64_t started,deadline;
    uint64_t modified,generated,send_errors,unsupported,signals;
    uint64_t headers_seen,headers_rejected,probes_started;
    uint64_t syn_tag[32],syn_log_ms[32],syn_suppressed;
    uint64_t signal_tag[32],signal_log_ms[32],signal_suppressed,renewals;
};
static volatile sig_atomic_t stop;
static volatile sig_atomic_t path_pending;
static void stopping(int signal) {(void)signal;stop=1;}
static void path_signal(int signal) {(void)signal;path_pending=1;}
static uint64_t now_ms(void) {struct timespec t;if(clock_gettime(CLOCK_MONOTONIC,&t))abort();return (uint64_t)t.tv_sec*1000+(unsigned)t.tv_nsec/1000000;}
static uint64_t wall_ms(void) {struct timespec t;if(clock_gettime(CLOCK_REALTIME,&t))abort();return (uint64_t)t.tv_sec*1000+(unsigned)t.tv_nsec/1000000;}
static void target_log(const char *event,const struct dpi_target *t,uint64_t now,uint32_t recipe) {
    char address[INET6_ADDRSTRLEN];if(!inet_ntop(t->family==4?AF_INET:AF_INET6,t->address,address,sizeof(address)))strcpy(address,"unknown");
    printf("event=%s ms=%" PRIu64 " host=%s ip=%s port=%u recipe=%u\n",event,now,t->host,address,t->port,recipe);fflush(stdout);
}
static void volume_log(const struct dpi_target *t,uint64_t now,uint32_t bytes,bool upload) {
    char address[INET6_ADDRSTRLEN];
    if(!inet_ntop(t->family==4?AF_INET:AF_INET6,t->address,address,sizeof(address)))strcpy(address,"unknown");
    printf("event=tcp-1620 ms=%" PRIu64 " host=%s ip=%s port=%u bytes=%u direction=%s\n",
        now,t->host[0]?t->host:"-",address,t->port,bytes,upload?"upload":"download");
    fflush(stdout);
}
/* Выданные раньше вердикты уходят до отправки сгенерированных кадров: пачка
 * вердиктов не должна пропустить настоящий пакет позже фейка следующего. */
static int raw_send(struct live *l,const struct dpi_batch *batch,uint32_t mark) {
    if(dpi_nfq_flush(&l->queue))return -1;
    return dpi_raw_send(&l->raw,batch,mark);
}
static int raw_send_client(struct live *l) {
    if(dpi_nfq_flush(&l->queue))return -1;
    return dpi_raw_send_client(&l->raw,&l->batch);
}
static bool active(const struct live *l) {for(unsigned i=0;i<DPI_MAX_LEGS;++i)if(l->probes.legs[i].stage!=DPI_PROBE_UNUSED)return true;return false;}
static bool applicable(const struct live *l,const struct dpi_recipe *r,const struct dpi_target *t) {
    return dpi_backend_supported(r,t->proto)&&dpi_recipe_target_allowed(r,t)&&
        (!l->client_known||t->proto!=6||dpi_backend_client_supported(r,&l->client_packet));
}
static unsigned tcp_trials(struct live *l,uint64_t now) {
    unsigned count=0;
    for(unsigned i=0;i<LIVE_APPLIED;++i){struct applied *a=&l->applied[i];
        if(!a->used||!a->tentative)continue;
        if(now>=a->at&&now-a->at<10000)++count;else a->used=false;
    }
    return count;
}
static bool tcp_trial_room(struct live *l,uint64_t now) {
    unsigned trials=tcp_trials(l,now);
    for(unsigned i=0;i<DPI_MAX_LEGS;++i)trials+=l->probes.legs[i].stage!=DPI_PROBE_UNUSED;
    for(unsigned i=0;i<LIVE_UDP_SAVED;++i)trials+=l->udp_saved[i].used&&l->udp_saved[i].trial;
    return trials<DPI_MAX_LEGS;
}
static void note_applied(struct live *l,uint64_t id,const struct pkt *p,const char *host,const struct dpi_recipe *r,uint64_t now) {
    if(p->proto!=6||!host||!host[0]||!r->id)return;
    struct applied *a=&l->applied[0];
    for(unsigned i=0;i<LIVE_APPLIED;++i){struct applied *v=&l->applied[i];
        if(v->used&&l->applied_ids[i]==id){a=v;break;}
        if(!v->used||(a->used&&v->at<a->at))a=v;}
    l->applied_ids[a-l->applied]=id;
    *a=(struct applied){.id=id,.at=now,.recipe=r->id,.used=true,
        .target={.family=p->family,.proto=6,.port=p->dport,.path_epoch=l->monitor.path_epoch}};
    memcpy(a->target.address,p->dst,16);strcpy(a->target.host,host);
    a->tentative=dpi_pick_cached(&l->picker,&a->target,now)==NULL;
    a->family=id&&id==l->family_flow;
}
static void signal_event(void *ctx,uint64_t id,const struct dpi_target *t,enum dpi_signal signal,uint64_t started,uint64_t now);
static void applied_reply(struct live *l,uint64_t id,uint64_t now) {
    for(unsigned i=0;i<LIVE_APPLIED;++i){
        if(l->applied_ids[i]!=id)continue;
        struct applied *a=&l->applied[i];if(!a->used)continue;
        a->used=false;
        if(now-a->at<=10000&&dpi_pick_renew(&l->picker,&a->target,a->recipe,now)){
            ++l->renewals;l->state_dirty=true;
            if(a->tentative)target_log("tcp-retained-prior-progress",&a->target,now,a->recipe);
            /* Рецепт семьи сработал на настоящем соединении: обход уже есть, а
             * проверка идёт фоном существующим тёплым перепроверочным поиском. */
            if(a->family&&l->learn&&!l->job&&!active(l)){
                struct dpi_target t=a->target;
                target_log("family-background-verify",&t,now,a->recipe);
                signal_event(l,0,&t,DPI_NONE,now,now);
                l->verify=l->job;
            }}
        return;}
}
static size_t tcp_record_length(const struct pkt *p) {
    return p->kind==PL_TLS_CH?5u+((unsigned)p->pl[3]<<8|p->pl[4]):0;
}
static struct tcp_hello_trace *tcp_trace_find(struct live *l,uint64_t id,bool insert) {
    struct tcp_hello_trace *old=&l->tcp_trace[0];
    for(unsigned i=0;i<DPI_HELLO_SLOTS;++i){
        struct tcp_hello_trace *v=&l->tcp_trace[i];
        if(v->used&&v->id==id)return v;
        if(!v->used||(old->used&&v->started<old->started))old=v;
    }
    return insert?old:NULL;
}
static void tcp_trace_first(struct live *l,uint64_t id,const struct pkt *p,uint64_t now,enum tcp_hello_phase phase) {
    if(!l->trace_budget)return;
    *tcp_trace_find(l,id,true)=(struct tcp_hello_trace){.used=true,.phase=phase,.id=id,.started=now,
        .seq=p->seq,.prefix=p->pl_len,.record=tcp_record_length(p)};
}
static void tcp_trace_next(struct live *l,const struct dpi_nfq_packet *q,const struct pkt *p,uint64_t now) {
    if(!l->trace_budget||q->reply||p->proto!=6)return;
    struct tcp_hello_trace *v=tcp_trace_find(l,q->flow_id,false);
    if(!v)return;
    if(now-v->started>2000||(p->tcp_flags&(PKT_F_SYN|PKT_F_FIN|PKT_F_RST))){v->used=false;return;}
    uint32_t off=p->seq-v->seq;
    if(!p->pl_len||!off||off>=v->record)return;
    const char *phases[]={"held","after-timeout","prefix","after-release"};
    --l->trace_budget;
    printf("event=client-hello-continuation flow=%" PRIu64 " phase=%s packet_id=%u sport=%u seq_offset=%u expected_offset=%zu payload=%zu"
           " since_first_ms=%" PRIu64 " ct_original_packets=%" PRIu64 "\n",
        q->flow_id,phases[v->phase],q->id,p->sport,off,v->prefix,p->pl_len,now-v->started,q->ct.original_packets);
    fflush(stdout);
}
static const struct dpi_recipe *preset_candidate(struct live *l,const struct dpi_target *t,uint64_t now,int *preset){
    /* Cooling includes unexpired TCP 16–20 no-bypass evidence (reason 13),
     * even after the ordinary retry interval has elapsed. */
    if(!l->learn||dpi_pick_cooling(&l->picker,t,now)||dpi_pick_exact_prior(&l->picker,t,now))return NULL;
    unsigned group;
    const struct dpi_recipe *r=bg_default(&l->bg,t,&group);
    if(r)*preset=(int)group;
    return r;
}
/* Preset trials are NOT exact winners and must not consume per-target trial slots. */
static void preset_flow(struct live *l,uint64_t id,const char *host,unsigned g,uint64_t now){
    unsigned i=id%128;l->bg_flows[i].id=id;l->bg_flows[i].host=dpi_tag_hash(host,strlen(host),0);
    l->bg_flows[i].group=g;l->bg_flows[i].generation=l->bg.lanes[g].result.at;l->bg_flows[i].until=now+10000;
}
static void preset_outcome(struct live *l,uint64_t id,bool ok,uint64_t now){
    unsigned i=id%128;if(!l->bg_flows[i].until||l->bg_flows[i].id!=id)return;
    unsigned g=l->bg_flows[i].group;
    if(now<=l->bg_flows[i].until&&l->bg_flows[i].generation==l->bg.lanes[g].result.at)
        bg_health(&l->bg,g,l->bg_flows[i].host,ok,now);
    l->bg_flows[i].until=0;
}
static void mark_applied(struct live *l,const struct pkt *p){
    dpi_probe_applied(&l->probes,p);
    if(l->bg.running)dpi_probe_applied(&l->bg.probes,p);
}
/* Also charge generated segments. This budgets NFQUEUE work and injection,
 * not socket traffic outside the queued prefix. */
static bool preset_take_packets(struct bgpick *b,unsigned count){
    if(count>BG_PACKET_LIMIT-b->packets||count>BG_LEG_PACKET_LIMIT-b->leg_packets)return false;
    b->packets+=count;b->leg_packets+=count;return true;
}
static bool preset_batch_allowed(struct live *l,const struct pkt *tuple,unsigned count){
    if(!tuple||!l->bg.running||!dpi_probe_recipe(&l->bg.probes,tuple))return true;
    return preset_take_packets(&l->bg,count);
}
static void held_release(struct live *l,struct held_hello *h,unsigned verdict) {
    for(unsigned i=0;i<h->count;++i)if(dpi_nfq_verdict(&l->queue,h->packets[i].q.id,verdict))stop=1;
    if(!h->quic&&l->trace_budget){
        struct tcp_hello_trace *v=tcp_trace_find(l,h->id,false);
        if(v&&v->phase==TCP_HELLO_HELD)v->phase=TCP_HELLO_RELEASED;
    }
    h->count=0;
}
static void held_tcp_expire(struct live *l,uint64_t now) {
    for(unsigned i=0;i<LIVE_HELD;++i){struct held_hello *h=&l->held[i];
        if(!h->count||h->quic||now-h->started<20)continue;
        if(l->trace_budget){
            struct tcp_hello_trace *v=tcp_trace_find(l,h->id,false);
            if(v)v->phase=TCP_HELLO_TIMEOUT;
            --l->trace_budget;
            printf("event=client-held-timeout flow=%" PRIu64 " packets=%u wait_ms=%" PRIu64
                   " reason=%s continuations=%u queue_received_delta=%" PRIu64 " queue_overruns_delta=%" PRIu64 "\n",
                h->id,h->count,now-h->started,h->continuations?"incomplete-or-uncovered":"no-continuation",
                h->continuations,l->queue.received-h->received,l->queue.overruns-h->overruns);
            fflush(stdout);
        }
        held_release(l,h,NF_ACCEPT);
    }
}
static struct held_hello *find_held_tcp(struct live *l,uint64_t id,struct held_hello **free_slot) {
    *free_slot=NULL;
    for(unsigned i=0;i<LIVE_HELD;++i){struct held_hello *h=&l->held[i];
        if(!h->count)*free_slot=h;
        else if(!h->quic&&h->id==id)return h;
    }
    return NULL;
}
static struct held_hello *hold_tcp(struct live *l,const struct dpi_nfq_packet *q,const struct pkt *p,
                                 const struct dpi_hello_name *name,struct held_hello *h,struct held_hello *free_slot,uint64_t now) {
    if(!p->pl_len&&!(p->tcp_flags&(PKT_F_SYN|PKT_F_FIN|PKT_F_RST)))return NULL;
    if(p->tcp_flags&(PKT_F_SYN|PKT_F_FIN|PKT_F_RST)){if(h)held_release(l,h,NF_ACCEPT);return NULL;}
    if(q->length>DPI_BACKEND_PACKET||(h&&h->count==3)){if(h)held_release(l,h,NF_ACCEPT);return NULL;}
    if(!h){
        size_t record=tcp_record_length(p);
        if(name->continuation||record<=p->pl_len||!free_slot)return NULL;
        h=free_slot;h->quic=false;h->id=q->flow_id;h->started=now;
        h->first_seq=p->seq;h->first_record=(unsigned)record;h->continuations=0;
        h->received=l->queue.received;h->overruns=l->queue.overruns;
        tcp_trace_first(l,q->flow_id,p,now,TCP_HELLO_HELD);
    }
    uint32_t off=p->seq-h->first_seq;
    if(off&&off<h->first_record)++h->continuations;
    struct held_packet *saved=&h->packets[h->count++];saved->q=*q;memcpy(saved->bytes,q->payload,q->length);saved->q.payload=saved->bytes;
    return h;
}
/* The SNI reassembler can outlive an NFQUEUE hold. Its record is evidence
 * for classification, not proof that we can still replace the original. */
static bool held_tcp_covers(const struct held_hello *h,const struct dpi_hello_name *name) {
    size_t covered=0;
    for(unsigned i=0;i<h->count;++i){const struct held_packet *v=&h->packets[i];struct pkt part;
        if(v->q.mark!=h->packets[0].q.mark||pkt_parse(v->bytes,v->q.length,&part))return false;
        size_t off=(uint32_t)(part.seq-name->sequence);
        if(off>covered)return false;
        size_t bytes=name->record_length-off;if(bytes>part.pl_len)bytes=part.pl_len;
        if(memcmp(part.pl,name->record+off,bytes))return false;
        if(off+bytes>covered)covered=off+bytes;
    }
    return covered==name->record_length;
}
static int held_tcp_emit(struct live *l,struct held_hello *h,const struct pkt *p,const struct dpi_hello_name *name,const struct dpi_recipe *recipe,uint64_t now,const struct pkt *probe_packet,int preset) {
    unsigned verdict=NF_ACCEPT;
    if(recipe&&recipe->count){
        struct held_packet *first=&h->packets[0];
        int generated=dpi_backend_record(first->bytes,first->q.length,recipe,name->record,name->record_length,name->sequence,&l->batch);
        if(generated>0&&l->batch.drop_original){
            /* Build trailing CCS/early data too, before sending any replacement.
             * Keep the original sequence numbers and do not replay overlaps. */
            size_t end=name->record_length;
            for(unsigned i=0;i<h->count;++i){const struct held_packet *v=&h->packets[i];struct pkt part;
                if(pkt_parse(v->bytes,v->q.length,&part)){generated=-1;break;}
                size_t off=(uint32_t)(part.seq-name->sequence);
                if(off+part.pl_len<=end)continue;
                if(dpi_backend_append_tail(v->bytes,v->q.length,end-off,&l->batch)<0){generated=-1;break;}
                end=off+part.pl_len;
            }
        }
        if(generated<0)++l->unsupported;
        else if(generated>0&&preset_batch_allowed(l,probe_packet,l->batch.count)){
            if(raw_send(l,&l->batch,first->q.mark))++l->send_errors;
            else{
                if(probe_packet)mark_applied(l,probe_packet);
                else if(preset>=0)preset_flow(l,h->id,name->host,(unsigned)preset,now);
                else note_applied(l,h->id,p,name->host,recipe,now);
                ++l->modified;l->generated+=l->batch.count;
                if(l->batch.drop_original)verdict=NF_DROP;
                if(l->trace_budget){--l->trace_budget;printf("event=client-held-mod host=%s recipe=%u packets=%u record=%zu wait_ms=%" PRIu64 "\n",name->host,recipe->id,h->count,name->record_length,now-h->started);fflush(stdout);}
            }
        }
    }
    held_release(l,h,verdict);return DPI_NFQ_DEFER;
}
/* -1 leaves the existing bounded hold/fail-open path in charge. A prefix
 * batch may contain only the current segment's real bytes, at their own SEQs.
 * In particular, never build it from the reassembler or truncate a fake. */
static int tcp_prefix_emit(struct live *l,const struct dpi_nfq_packet *q,const struct pkt *p,
                           const struct dpi_recipe *recipe,const struct pkt *probe_packet,uint64_t now) {
    struct dpi_target t={.family=p->family,.proto=6,.port=p->dport,.path_epoch=l->monitor.path_epoch};
    if(!pkt_sni(p,t.host,sizeof(t.host)))return -1;
    memcpy(t.address,p->dst,16);
    bool trial=false,family=false;int preset=-1;
    if(!probe_packet){
        const struct dpi_cache_entry *cached=dpi_pick_cached(&l->picker,&t,now);
        if(cached)recipe=&cached->winner;
        else if(!(recipe=preset_candidate(l,&t,now,&preset))&&l->learn&&tcp_trial_room(l,now)){
            recipe=dpi_pick_trial_candidate(&l->picker,&t,now);
            if(!recipe){recipe=dpi_pick_family_candidate(&l->picker,&t,now);family=recipe!=NULL;}
            trial=recipe!=NULL;
        }
    }
    if(!recipe||recipe->count!=1||!dpi_recipe_target_allowed(recipe,&t))return -1;
    const struct dpi_modification *m=&recipe->mods[0];
    if((m->kind!=DPI_MOD_SPLIT&&m->kind!=DPI_MOD_DISORDER)||m->overlap||
       (m->position!=DPI_POS_MIDSLD&&m->position!=DPI_POS_SNIEXT))return -1;
    /* Use the same cut markers as for a complete record. Build first: a
     * rejected prefix must not consume the one-shot retained/family trial. */
    int built=dpi_backend_build(q->payload,q->length,recipe,&l->batch);
    if(built<=0||!l->batch.drop_original)return -1;
    if(!preset_batch_allowed(l,probe_packet,l->batch.count))return NF_ACCEPT;
    if(trial){
        recipe=family?dpi_pick_family_trial(&l->picker,&t,now):dpi_pick_trial(&l->picker,&t,now);
        if(!recipe)return -1;
        if(family)l->family_flow=q->flow_id;
        target_log(family?"tcp-family-first-trial":"tcp-retained-prior-trial",&t,now,recipe->id);
    }
    if(raw_send(l,&l->batch,q->mark)){++l->send_errors;return NF_ACCEPT;}
    if(probe_packet)mark_applied(l,probe_packet);
    else if(preset>=0)preset_flow(l,q->flow_id,t.host,(unsigned)preset,now);
    else note_applied(l,q->flow_id,p,t.host,recipe,now);
    ++l->modified;l->generated+=l->batch.count;
    tcp_trace_first(l,q->flow_id,p,now,TCP_HELLO_PREFIX);
    if(l->trace_budget){
        --l->trace_budget;
        printf("event=client-prefix-mod host=%s recipe=%u flow=%" PRIu64 " packet_id=%u sport=%u payload=%zu record=%zu wait_ms=0\n",
            t.host,recipe->id,q->flow_id,q->id,p->sport,p->pl_len,tcp_record_length(p));
        fflush(stdout);
    }
    return NF_DROP;
}
static void emit_initials(struct live *l,struct initial_saved *s,const struct dpi_recipe *recipe,uint16_t port,uint64_t now) {
    struct dpi_quic_session *session=&l->quic.sessions[s->session];
    bool sent=false;size_t offset=0;
            printf("event=quic-recovery-detail parts=%u saved_bytes=%zu session_tries=%u\n",s->count,s->length,session->tries);fflush(stdout);
            for(unsigned part=0;part<s->count;++part){size_t length=s->lengths[part];struct pkt packet;
                if(offset+length>s->length||pkt_parse(s->bytes+offset,length,&packet))break;
                if(port){
                    uint8_t *bytes=s->bytes+offset;size_t udp=(size_t)(packet.pl-bytes)-8;
                    bytes[udp]=(uint8_t)(port>>8);bytes[udp+1]=(uint8_t)port;
                    memcpy(bytes+(packet.family==4?12:8),s->ct.reply.destination,packet.family==4?4:16);
                    if(pkt_parse(bytes,length,&packet))break;
                }
                struct dpi_quic_open opened;
                if(dpi_quic_open(packet.pl,packet.pl_len,&session->client_keys,session->client_expected,&opened)||
                   opened.wire.packet_length!=packet.pl_len||packet.pl_len<1200)break;
                int generated=0;
                if(recipe)generated=dpi_quic_backend(s->bytes+offset,length,recipe,&opened,&session->client_keys,session->cut,&l->batch);
                if(!recipe||!generated){
                    /* A later CRYPTO fragment can lie beyond the SNI cut. It
                     * still must reach the peer exactly once in this recovery. */
                    l->batch.count=1;l->batch.drop_original=true;l->batch.packets[0].length=length;
                    memcpy(l->batch.packets[0].data,s->bytes+offset,length);
                    generated=dpi_packet_checksums(l->batch.packets[0].data,length)?-1:1;
                }
                if(generated<0){++l->unsupported;break;}
                if(raw_send(l,&l->batch,s->mark)){++l->send_errors;break;}
                if(recipe&&!l->batch.drop_original){l->batch.count=1;l->batch.packets[0].length=length;
                    memcpy(l->batch.packets[0].data,s->bytes+offset,length);if(dpi_packet_checksums(l->batch.packets[0].data,length)||raw_send(l,&l->batch,s->mark)){++l->send_errors;break;}}
                sent=true;offset+=length;
            }
            if(sent){s->used=false;target_log(port?"quic-port-migrated":"quic-initial-retransmit",&s->target,now,recipe?recipe->id:0);}
}
static bool migration_guard(void *ctx,uint64_t tag) {
    struct live *l=ctx;
    for(unsigned i=0;i<LIVE_INITIALS;++i){struct initial_saved *s=&l->initials[i];if(!s->used||s->id!=tag||s->session>=DPI_QUIC_SESSIONS)continue;
        struct dpi_quic_session *q=&l->quic.sessions[s->session];
        if(!q->used||q->generation!=s->generation||q->server_initial)return false;
        for(unsigned j=0;j<DPI_QUIC_SESSIONS;++j){const struct dpi_quic_session *other=&l->quic.sessions[j];
            if(other->used&&other->generation!=q->generation&&other->owner==q->owner&&
               other->flow_id==q->flow_id&&other->server_initial)return false;}
        return true;
    }
    return false;
}
static void migration_done(void *ctx,uint64_t tag,bool success,uint16_t port) {
    struct live *l=ctx;uint64_t now=now_ms();
    for(unsigned i=0;i<LIVE_INITIALS;++i){struct initial_saved *s=&l->initials[i];if(!s->used||s->id!=tag)continue;
        s->migrating=false;
        if(!migration_guard(l,tag))return;
        const struct dpi_recipe *recipe=s->recovery_recipe.count?&s->recovery_recipe:NULL;
        if(!success)target_log("quic-port-migration-refused",&s->target,now,recipe?recipe->id:0);
        emit_initials(l,s,recipe,success?port:0,now);
    }
}
static void recover(struct live *l,const struct dpi_target *t,uint64_t now) {
    if(t->proto==17){
        const struct dpi_cache_entry *cached=dpi_pick_cached(&l->picker,t,now);
        for(unsigned i=0;i<LIVE_INITIALS;++i){struct initial_saved *s=&l->initials[i];
            if(!s->used||!s->failed||now<s->updated||now-s->updated>10000||s->session>=DPI_QUIC_SESSIONS||
               s->target.family!=t->family||s->target.proto!=t->proto||s->target.variant!=t->variant||s->target.port!=t->port||
               s->target.path_epoch!=t->path_epoch||memcmp(s->target.address,t->address,16)||strcmp(s->target.host,t->host))continue;
            struct dpi_quic_session *session=&l->quic.sessions[s->session];
            if(!session->used||session->generation!=s->generation||session->server_initial)continue;
            const struct dpi_recipe *recipe=cached?&cached->winner:NULL;
            if(s->migrating)continue;
            if(s->ct.complete&&l->migrations.fd>=0){
                s->recovery_recipe=recipe?*recipe:(struct dpi_recipe){0};
                if(dpi_migration_start(&l->migrations,&s->ct,s->id,now)>=0){
                    s->migrating=true;target_log("quic-port-migration-start",t,now,recipe?recipe->id:0);continue;
                }
            }
            emit_initials(l,s,recipe,0,now);

        }
        return;
    }
    for(unsigned i=0;i<LIVE_STALLED;++i){struct stalled *s=&l->stalled[i];
        if(!s->used||!s->failed||now<s->updated||now-s->updated>15000||s->target.family!=t->family||
           s->target.proto!=t->proto||s->target.variant!=t->variant||
           s->target.port!=t->port||s->target.path_epoch!=t->path_epoch||memcmp(s->target.address,t->address,16)||strcmp(s->target.host,t->host))continue;
        l->batch.count=1;l->batch.drop_original=false;
        if(!dpi_backend_reset(&s->packet,s->client,s->port,&l->batch.packets[0])&&!raw_send_client(l)){
            s->used=false;target_log("client-reset",t,now,0);
        }else ++l->send_errors;
    }
}
static void remember_initial(struct live *l,uint64_t id,const struct dpi_nfq_packet *q,const struct pkt *p,const struct dpi_quic_name *name,uint64_t now) {
    if(!name->session||!name->opened||!name->host||q->reply||q->length>DPI_BACKEND_PACKET||p->pl_len<1200)return;
    if(name->opened->wire.packet_length!=p->pl_len){
        if(l->trace_budget){--l->trace_budget;printf("event=quic-recovery-ineligible wire_bytes=%zu datagram_bytes=%zu\n",name->opened->wire.packet_length,p->pl_len);fflush(stdout);}
        return;
    }
    struct initial_saved *s=NULL,*old=&l->initials[0];
    for(unsigned i=0;i<LIVE_INITIALS;++i){struct initial_saved *v=&l->initials[i];
        if(v->used&&v->id==id)s=v;
        if(!v->used||(old->used&&v->updated<old->updated))old=v;}
    if(!s){s=old;s->failed=false;s->migrating=false;memset(&s->ct,0,sizeof(s->ct));s->started=now;s->count=0;s->length=0;}
    s->used=true;s->id=id;s->updated=now;s->session=(uint16_t)(name->session-l->quic.sessions);s->generation=name->session->generation;
    s->mark=q->mark;
    if(dpi_ct_source_nat_only(&q->ct)&&q->ct.original.dport==p->dport&&
       !memcmp(q->ct.original.destination,p->dst,16)){
        /* Several queued Initials can still have distinct unconfirmed IDs.
         * The first accepted packet confirms its row; keep that first ID
         * until metadata from a confirmed packet supersedes it. */
        if(!s->ct.complete||(q->ct.status&IPS_CONFIRMED))s->ct=q->ct;
    }else memset(&s->ct,0,sizeof(s->ct));
    bool duplicate=false;size_t offset=0;
    for(unsigned i=0;i<s->count;++i){if(s->lengths[i]==q->length&&!memcmp(s->bytes+offset,q->payload,q->length))duplicate=true;offset+=s->lengths[i];}
    if(!duplicate&&s->count<3&&q->length<=sizeof(s->bytes)-s->length){s->lengths[s->count++]=(uint16_t)q->length;
        memcpy(s->bytes+s->length,q->payload,q->length);s->length+=q->length;}
    s->target=(struct dpi_target){.family=p->family,.proto=17,.variant=name->session->version==DPI_QUIC_V1?1:2,.port=p->dport,.path_epoch=l->monitor.path_epoch};
    memcpy(s->target.address,p->dst,16);strcpy(s->target.host,name->host);
}
static void remember(struct live *l,const struct dpi_nfq_packet *q,const struct pkt *p,const char *host,uint64_t now) {
    struct stalled *s=NULL,*old=&l->stalled[0];
    for(unsigned i=0;i<LIVE_STALLED;++i){struct stalled *v=&l->stalled[i];
        if(v->used&&v->id==q->flow_id)s=v;
        if(!v->used||(old->used&&v->updated<old->updated))old=v;
    }
    if(p->tcp_flags&(PKT_F_FIN|PKT_F_RST)){if(s)s->used=false;return;}
    if(q->reply){if(s&&p->pl_len){if(l->watch_active&&dpi_probe_resource_known(&l->probes,&s->target))s->failed=false;else s->used=false;}return;}
    if(!host[0]||!q->original_tuple||q->original_family!=p->family||!(p->tcp_flags&PKT_F_ACK))return;
    if(!s){s=old;memset(s,0,sizeof(*s));s->used=true;s->id=q->flow_id;}
    s->packet=*p;s->packet.pl=NULL;s->packet.pl_len=0;s->updated=now;
    memcpy(s->client,q->original_source,16);s->port=q->original_sport;
    s->target=(struct dpi_target){.family=p->family,.proto=p->proto,.port=p->dport,.path_epoch=l->monitor.path_epoch};
    memcpy(s->target.address,p->dst,16);strcpy(s->target.host,host);
}
static void refine_failed(struct live *l,const struct dpi_leg *leg,const struct dpi_probe_result *r) {
    if(!l->job||leg->target.proto!=6||leg->recipe.count!=1||
       leg->target.family!=l->target.family||leg->target.proto!=l->target.proto||
       leg->target.port!=l->target.port||leg->target.path_epoch!=l->target.path_epoch||
       memcmp(leg->target.address,l->target.address,16)||strcmp(leg->target.host,l->target.host)||
       !r->modification_applied||r->tls_exchange_ok||r->certificate_ok||r->unique_bytes||(r->failure!=DPI_PROBE_FAILURE_TIMEOUT&&r->failure!=DPI_PROBE_FAILURE_TRANSPORT))return;
    const struct dpi_modification *m=&leg->recipe.mods[0];
    if(m->repeats!=1||m->position||m->overlap)return;
    uint16_t shape=0;uint8_t fooling=0;
    if(m->kind==DPI_MOD_SPLIT&&!m->fooling)shape=1u<<1;
    else if(m->kind==DPI_MOD_DISORDER&&!m->fooling)shape=1u<<2;
    else if(m->kind==DPI_MOD_FAKE_TLS&&(m->fooling==DPI_FOOL_MD5||
            m->fooling==DPI_FOOL_BADSEQ||m->fooling==DPI_FOOL_BADSUM)){
        fooling=m->fooling;if(fooling==DPI_FOOL_MD5)shape=1u<<3;
    }else return;
    /* A short warm slice can simply be below the peer's RTT. */
    if(leg->deadline_ms<l->started||(r->failure==DPI_PROBE_FAILURE_TIMEOUT&&
       !r->unique_bytes&&leg->deadline_ms-l->started<=700))return;
    l->failed_tcp|=shape;l->failed_fooling|=fooling;
    unsigned changed=0;
    if(l->next<l->count){
        changed=dpi_compose_refine(l->failed_tcp,l->candidates+l->next,l->count-l->next);
        changed+=dpi_compose_fooling(l->failed_tcp,l->failed_fooling,l->candidates,l->count,l->next);
    }
    if(changed){
        for(unsigned i=l->next;i<l->count;)if(!applicable(l,&l->candidates[i],&l->target)){
            memmove(l->candidates+i,l->candidates+i+1,(l->count-i-1)*sizeof(l->candidates[0]));--l->count;
        }else ++i;
        target_log("interaction-candidate-added",&leg->target,now_ms(),leg->recipe.id);
    }
}
static void bulk_stop(struct live *l) {
    for(unsigned i=0;i<DPI_MAX_LEGS;++i){dpi_probe_cancel(&l->probes,i);l->picker.legs[i].used=false;}
    l->bulk_ready=0;l->job=l->volume=false;
}
static void evidence(struct live *,const struct dpi_leg *,const struct dpi_probe_result *,enum dpi_reason,uint64_t);
static void record_http_success(struct live *,const struct dpi_leg *,const struct dpi_probe_result *,uint64_t,uint8_t);
static void bulk_publish(struct live *l,uint64_t now) {
    uint64_t compare=l->bulk_symptom_ms+650;
    if(compare<l->started+50)compare=l->started+50;
    if(!l->bulk_ready||(!l->bulk_known_done&&now<compare)||now<l->bulk_ready_ms+40)return;
    for(unsigned i=0;i<DPI_MAX_LEGS;++i){const struct dpi_probe *p=&l->probes.legs[i];
        if(p->stage!=DPI_PROBE_UNUSED&&dpi_recipe_signature(&p->leg.recipe)==dpi_recipe_signature(&l->bulk_known)&&
           p->last_body_ms&&now-p->last_body_ms<40&&now<l->bulk_ready_ms+900)return;
    }
    struct dpi_probe_result proof=l->bulk_proof;
    for(unsigned i=0;i<DPI_MAX_LEGS;++i){struct dpi_leg leg=l->picker.legs[i];
        if(!leg.used||leg.id!=l->bulk_ready)continue;
        if(dpi_pick_result(&l->picker,leg.id,&proof,now)&&dpi_pick_confirm(&l->picker,&leg.target,leg.recipe.id,&proof,now)){
            l->winner=true;
            evidence(l,&leg,&proof,DPI_R_CONFIRMED,now);
            record_http_success(l,&leg,&proof,now,l->client_known?dpi_backend_client_capabilities(&l->client_packet):0);
            target_log("bulk-switch-confirmed",&leg.target,now,leg.recipe.id);
            printf("event=bulk-latency total_ms=%" PRIu64 " symptom_ms=%" PRIu64 "\n",now-l->started,now-l->bulk_symptom_ms);fflush(stdout);
            recover(l,&leg.target,now);bulk_stop(l);
        }else l->bulk_ready=0;
        return;
    }
    l->bulk_ready=0;
}
static bool http_target(const struct dpi_target *t) {
    return t->proto==6||(t->proto==17&&(t->variant==1||t->variant==2));
}
static bool direct_failed(const struct dpi_probe_result *r) {
    return !r->status&&(r->failure==DPI_PROBE_FAILURE_TRANSPORT||r->failure==DPI_PROBE_FAILURE_TIMEOUT);
}
static uint8_t http_stage(const struct dpi_target *t,const struct dpi_probe_result *r) {
    /* On media hosts a completed small response proves reachability, not bulk transfer. */
    return dpi_target_googlevideo(t)&&r->unique_bytes<DPI_MEDIA_BODY_BYTES?DPI_STAGE_HANDSHAKE:DPI_STAGE_BODY;
}
static enum dpi_reason http_reason(const struct dpi_probe_result *r) {
    switch(r->failure){
    case DPI_PROBE_FAILURE_TIMEOUT:return DPI_R_TIMEOUT;
    case DPI_PROBE_FAILURE_CERTIFICATE:return DPI_R_CERTIFICATE;
    case DPI_PROBE_FAILURE_TRANSPORT:return DPI_R_TRANSPORT;
    default:return DPI_R_APPLICATION;
    }
}
static void evidence(struct live *l,const struct dpi_leg *leg,const struct dpi_probe_result *r,enum dpi_reason why,uint64_t now) {
    const struct dpi_target *t=&leg->target;
    struct dpi_cache_entry *c=dpi_pick_slot(&l->picker,t);
    c->evidence=(struct dpi_evidence){why,leg->recipe.id,r->status,r->unique_bytes,now+DPI_TLS_LEARNED_MS};
    l->state_dirty=true;
    char ip[INET6_ADDRSTRLEN];inet_ntop(t->family==4?AF_INET:AF_INET6,t->address,ip,sizeof(ip));
    printf("event=probe-evidence ms=%" PRIu64 " host=%s ip=%s port=%u af=%u proto=%u variant=%u epoch=%u recipe=%u reason=%u status=%u bytes=%" PRIu64 "\n",
        now,t->host,ip,t->port,t->family,t->proto,t->variant,t->path_epoch,leg->recipe.id,why,r->status,r->unique_bytes);fflush(stdout);
}
static void stop_http_control(struct live *l,const struct dpi_target *t,uint64_t now,bool reachable) {
    struct dpi_cache_entry *c=dpi_pick_slot(&l->picker,t);
    if(reachable||!c->confirmed){
        c->winner=c->backup=(struct dpi_recipe){0};c->confirmed=false;
        c->expires_ms=c->learned_until_ms=c->trial_started_ms=0;
    }
    dpi_pick_pause(&l->picker,t,now);l->baseline=false;
    if(reachable){
        target_log(l->bulk?"bulk-control-healthy":"direct-ok",t,now,0);
        if(t->proto==17)recover(l,t,now);
    }
    bulk_stop(l);
}
static void record_http_success(struct live *l,const struct dpi_leg *leg,const struct dpi_probe_result *r,uint64_t now,uint8_t caps) {
    uint8_t stage=http_stage(&leg->target,r);
    dpi_pick_record_context(&l->picker,&leg->target,&leg->recipe,true,true,stage,caps);
    if(stage==DPI_STAGE_BODY&&dpi_target_googlevideo(&leg->target))target_log("media-body-evidence",&leg->target,now,leg->recipe.id);
}
static void volume_result(struct live *l,const struct dpi_leg *leg,const struct dpi_probe_result *r,uint64_t now,uint8_t caps) {
    const struct dpi_target *t=&leg->target;
    if(!leg->id){
        if(!l->baseline)return;
        l->direct=*r;l->baseline=false;
        if(r->volume_stalled){
            if(l->volume_unseen_bytes)volume_log(t,now,l->volume_unseen_bytes,false);
            target_log("direct-failed",t,now,0);return;
        }
        /* A healthy control after a passive keep-alive lookalike is not a
         * reason to discard a previously confirmed recipe or mark the site. */
        if(l->volume_unseen_bytes){dpi_pick_pause(&l->picker,t,now);bulk_stop(l);return;}
        evidence(l,leg,r,r->volume_ok?DPI_R_DIRECT_BODY:DPI_R_TCP_1620_UNVERIFIED,now);
        if(r->volume_ok)stop_http_control(l,t,now,true);
        else{
            target_log("tcp-1620-unverified",t,now,0);
            dpi_pick_pause(&l->picker,t,now);bulk_stop(l);
        }
        return;
    }
    if(!l->direct.volume_stalled)return;
    if(r->volume_ok&&r->modification_applied){
        if(dpi_pick_result(&l->picker,leg->id,r,now)&&dpi_pick_confirm(&l->picker,t,leg->recipe.id,r,now)){
            evidence(l,leg,r,DPI_R_TCP_1620_CONFIRMED,now);
            dpi_pick_record_context(&l->picker,t,&leg->recipe,true,true,DPI_STAGE_BODY,caps);
            target_log("tcp-1620-confirmed",t,now,leg->recipe.id);
            bulk_stop(l);
        }
    }else{
        (void)dpi_pick_result(&l->picker,leg->id,&(struct dpi_probe_result){0},now);
        target_log("probe-failed",t,now,leg->recipe.id);
    }
}
static void http_result(struct live *l,const struct dpi_leg *leg,const struct dpi_probe_result *r,uint64_t now,uint8_t caps) {
    const struct dpi_target *t=&leg->target;
    bool complete=dpi_probe_http_complete(r),tls_only=r->handshake_only&&r->tls_exchange_ok&&r->certificate_ok;
    if(!leg->id){
        if(!l->baseline)return;
        l->direct=*r;l->baseline=false;
        if(complete){
            evidence(l,leg,r,DPI_R_DIRECT_BODY,now);
            if(l->bulk)stop_http_control(l,t,now,true);
            return;
        }
        if(tls_only&&!r->failure){
            evidence(l,leg,r,DPI_R_HANDSHAKE_ONLY,now);
            stop_http_control(l,t,now,false);return;
        }
        evidence(l,leg,r,http_reason(r),now);
        if(direct_failed(r))target_log(l->bulk?"bulk-direct-failed":"direct-failed",t,now,0);
        else{
            target_log(l->bulk?"bulk-control-inconclusive":"control-incompatible",t,now,0);
            stop_http_control(l,t,now,false);
        }
        return;
    }
    if(l->baseline)return;
    if(dpi_probe_http_complete(&l->direct)){
        /* A working control is never a contrast. Keep looking only until a
         * matching answer or the end of the bounded comparison round. */
        if(complete&&l->direct.status==r->status&&l->direct.unique_bytes==r->unique_bytes){
            evidence(l,leg,r,DPI_R_UNSUITABLE,now);
            stop_http_control(l,t,now,true);
        }else (void)dpi_pick_result(&l->picker,leg->id,&(struct dpi_probe_result){0},now);
        return;
    }
    if(!direct_failed(&l->direct))return;
    if((complete||tls_only)&&!r->modification_applied){
        evidence(l,leg,r,DPI_R_UNMODIFIED,now);
        (void)dpi_pick_result(&l->picker,leg->id,&(struct dpi_probe_result){0},now);
        return;
    }
    if(l->bulk){
        bool known=l->bulk_known.id&&dpi_recipe_signature(&leg->recipe)==dpi_recipe_signature(&l->bulk_known);
        if(complete&&!known&&now<leg->deadline_ms){
            if(!l->bulk_ready){
                l->bulk_ready=leg->id;l->bulk_ready_ms=now;l->bulk_proof=*r;
                /* Keep the completed leg reserved for the bounded comparison. */
                for(unsigned i=0;i<DPI_MAX_LEGS;++i)if(l->picker.legs[i].used&&l->picker.legs[i].id==leg->id)
                    l->picker.legs[i].deadline_ms=now+1000;
            }else (void)dpi_pick_result(&l->picker,leg->id,&(struct dpi_probe_result){0},now);
            bulk_publish(l,now);return;
        }
        if(!complete&&known)l->bulk_known_done=true;
        if(!complete&&(!tls_only||l->bulk_known.id)){
            evidence(l,leg,r,http_reason(r),now);
            (void)dpi_pick_result(&l->picker,leg->id,&(struct dpi_probe_result){0},now);
            target_log("bulk-probe-failed",t,now,leg->recipe.id);bulk_publish(l,now);return;
        }
    }
    if(complete||tls_only){
        if(!dpi_pick_result(&l->picker,leg->id,r,now))return;
        l->winner=true;
        if(complete&&dpi_pick_confirm(&l->picker,t,leg->recipe.id,r,now)){
            evidence(l,leg,r,DPI_R_CONFIRMED,now);
            record_http_success(l,leg,r,now,caps);
            target_log(l->bulk?"bulk-control-healthy":"confirmed",t,now,leg->recipe.id);
        }else if(tls_only){
            evidence(l,leg,r,DPI_R_HANDSHAKE_ONLY,now);
            dpi_pick_record_context(&l->picker,t,&leg->recipe,true,true,DPI_STAGE_HANDSHAKE,caps);
            if(dpi_pick_tls_learn(&l->picker,t,&leg->recipe,r,now))target_log("tls-family-evidence",t,now,leg->recipe.id);
            target_log("switch-provisional",t,now,leg->recipe.id);
            target_log("provisional-only",t,now,leg->recipe.id);
        }
        if(!l->bulk||!l->bulk_known.id)recover(l,t,now);
        bulk_stop(l);return;
    }
    evidence(l,leg,r,http_reason(r),now);
    refine_failed(l,leg,r);
    (void)dpi_pick_result(&l->picker,leg->id,&(struct dpi_probe_result){0},now);
    bool inconclusive=r->failure==DPI_PROBE_FAILURE_TIMEOUT&&!r->unique_bytes&&leg->deadline_ms>=l->started&&leg->deadline_ms-l->started<=700;
    if(inconclusive)l->warm_timeout=true;
    if(!inconclusive&&!r->certificate_ok&&(r->failure==DPI_PROBE_FAILURE_TRANSPORT||r->failure==DPI_PROBE_FAILURE_TIMEOUT))
        dpi_pick_record_context(&l->picker,t,&leg->recipe,false,r->modification_applied,DPI_STAGE_HANDSHAKE,caps);
    target_log("probe-failed",t,now,leg->recipe.id);
    printf("event=probe-detail failure=%u applied=%u bytes=%" PRIu64 "\n",r->failure,r->modification_applied,r->unique_bytes);fflush(stdout);
}
static void probe_event(void *ctx,const struct dpi_leg *leg,const struct dpi_probe_result *result,bool final,uint64_t now) {
    struct live *l=ctx;
    if(!l->job||!dpi_target_equal(&l->target,&leg->target)||leg->target.path_epoch!=l->monitor.path_epoch)return;
    uint8_t capabilities=l->client_known?dpi_backend_client_capabilities(&l->client_packet):0;
    if(result->progress_only){
        if(l->bulk){uint64_t until=now+5000;if(until>l->started+10000)until=l->started+10000;
            for(unsigned i=0;i<DPI_MAX_LEGS;++i)if(l->probes.legs[i].stage!=DPI_PROBE_UNUSED&&l->probes.legs[i].leg.id==leg->id){
                l->probes.legs[i].leg.deadline_ms=until;
            }
            for(unsigned i=0;i<DPI_MAX_LEGS;++i)if(l->picker.legs[i].used&&l->picker.legs[i].id==leg->id)l->picker.legs[i].deadline_ms=until;
            if(l->deadline<until)l->deadline=until;
            target_log("bulk-confirmation-deferred",&leg->target,now,leg->recipe.id);
        }
        return;
    }
    if(http_target(&leg->target)){
        if(final){
            if(leg->volume)volume_result(l,leg,result,now,capabilities);
            else http_result(l,leg,result,now,capabilities);
        }
        return;
    }
    if(leg->id==0){ /* direct control never trains a modification */
        if(result->exchange_ok||result->tls_exchange_ok){if(leg->target.proto==17)recover(l,&leg->target,now);target_log("direct-ok",&leg->target,now,0);dpi_pick_pause(&l->picker,&leg->target,now);l->job=false;l->baseline=false;
            for(unsigned i=0;i<DPI_MAX_LEGS;++i)dpi_probe_cancel(&l->probes,i);}
        else if(final){
            if(result->failure==DPI_PROBE_FAILURE_CERTIFICATE||result->failure==DPI_PROBE_FAILURE_APPLICATION){
                target_log("control-incompatible",&leg->target,now,0);dpi_pick_pause(&l->picker,&leg->target,now);l->job=false;
            }else target_log("direct-failed",&leg->target,now,0);
            l->baseline=false;
        }
        return;
    }
    if(!final){
        if(dpi_pick_result(&l->picker,leg->id,result,now)){
            l->winner=true;l->state_dirty=true;target_log("switch-provisional",&leg->target,now,leg->recipe.id);
            recover(l,&leg->target,now);
            printf("event=latency total_ms=%" PRIu64 "\n",now-l->started);fflush(stdout);
            for(unsigned i=0;i<DPI_MAX_LEGS;++i){struct dpi_probe *p=&l->probes.legs[i];
                if(p->stage!=DPI_PROBE_UNUSED){if(p->leg.id!=leg->id)dpi_probe_cancel(&l->probes,i);
                    else p->leg.deadline_ms=now+5000; /* separate bounded deferred confirmation */}}
        }
    }else{
        if(!result->exchange_ok){
            (void)dpi_pick_result(&l->picker,leg->id,result,now);
            if(result->failure==DPI_PROBE_FAILURE_TRANSPORT||result->failure==DPI_PROBE_FAILURE_TIMEOUT)
                dpi_pick_record_context(&l->picker,&leg->target,&leg->recipe,false,result->modification_applied,DPI_STAGE_UDP,capabilities);
            target_log("probe-failed",&leg->target,now,leg->recipe.id);
            if(l->winner){l->state_dirty=true;dpi_pick_invalidate(&l->picker,&leg->target,now);target_log("rollback",&leg->target,now,leg->recipe.id);}
        }
        if(l->winner)l->job=false;
    }
}
static bool signal_quiet(struct live *l,const struct dpi_target *t,enum dpi_signal signal,uint64_t now,uint64_t interval) {
    uint64_t tag=dpi_tag_hash(t->address,16,((uint64_t)t->port<<16)|((uint64_t)t->proto<<8)|signal);
    for(size_t i=0;t->host[i];++i)tag=(tag^(unsigned char)t->host[i])*UINT64_C(1099511628211);
    unsigned slot=(unsigned)tag&31u;
    if(l->signal_tag[slot]==tag&&now>=l->signal_log_ms[slot]&&now-l->signal_log_ms[slot]<interval){++l->signal_suppressed;return true;}
    l->signal_tag[slot]=tag;l->signal_log_ms[slot]=now;return false;
}
static void signal_event(void *ctx,uint64_t id,const struct dpi_target *t,enum dpi_signal signal,uint64_t started,uint64_t now) {
    struct live *l=ctx;if(signal!=DPI_NONE&&signal!=DPI_TCP_1620_CHECK){++l->signals;preset_outcome(l,id,false,now);}
    bool volume=signal==DPI_TCP_1620||signal==DPI_TCP_1620_UPLOAD||signal==DPI_TCP_1620_CHECK;
    uint32_t unseen=0;
    if(volume){
        bool upload=signal==DPI_TCP_1620_UPLOAD;
        uint32_t bytes=dpi_monitor_volume_bytes(&l->monitor,id,!upload);
        if(signal==DPI_TCP_1620_CHECK){
            if(!l->watch_active||!dpi_probe_resource_known(&l->probes,t))return;
            unseen=bytes;
        }else if(!signal_quiet(l,t,signal,now,5000)){
            if(l->volume&&l->job&&dpi_target_equal(&l->target,t)&&!upload)l->volume_unseen_bytes=0;
            volume_log(t,now,bytes,upload);
        }
        if(!l->learn||!t->host[0]||(l->job&&(l->volume||dpi_target_equal(&l->target,t))))return;
        struct dpi_cache_entry *c=dpi_pick_slot(&l->picker,t);
        if(dpi_pick_cooling(&l->picker,t,now))return;
        if(signal==DPI_TCP_1620_UPLOAD||!l->watch_active||!dpi_probe_resource_known(&l->probes,t)){
            /* The checker sends data. Never replay a user's POST (or use a
             * download as evidence for an upload symptom). */
            if(c->evidence.until_ms<=now||c->evidence.reason!=DPI_R_TCP_1620_CONFIRMED){
                c->evidence=(struct dpi_evidence){.reason=DPI_R_TCP_1620_UNVERIFIED,.bytes=bytes,.until_ms=now+DPI_TLS_LEARNED_MS};
                l->state_dirty=true;
            }
            return;
        }
    }
    /* Header watcher is initially observational: a bulk signature is not
     * permission to reset or replay an application connection. */
    if(signal==DPI_FREEZE&&(!l->watch_active||!dpi_probe_resource_known(&l->probes,t))){
        if(!signal_quiet(l,t,signal,now,30000))target_log("bulk-stall-suspected",t,now,0);
        return;}
    if(t->proto==6&&signal!=DPI_NONE)for(unsigned i=0;i<LIVE_APPLIED;++i)
        if(l->applied[i].used&&l->applied[i].tentative&&l->applied[i].id==id)l->applied[i].used=false;
    if(signal==DPI_SYN_SILENT||signal==DPI_SYN_RST){
        uint64_t tag=dpi_tag_hash(t->address,16,((uint64_t)t->port<<16)|((uint64_t)t->family<<8)|signal);
        unsigned slot=(unsigned)tag&31u;
        if(l->syn_tag[slot]==tag&&now>=l->syn_log_ms[slot]&&now-l->syn_log_ms[slot]<5000){++l->syn_suppressed;return;}
        l->syn_tag[slot]=tag;l->syn_log_ms[slot]=now;target_log(dpi_signal_name(signal),t,now,0);return;
    }
    if(!volume&&signal!=DPI_NONE)for(unsigned i=0;i<LIVE_STALLED;++i)if(l->stalled[i].used&&l->stalled[i].id==id){l->stalled[i].failed=true;l->stalled[i].started=started;}
    if(!volume&&signal!=DPI_NONE)for(unsigned i=0;i<LIVE_INITIALS;++i)if(l->initials[i].used&&l->initials[i].id==id){l->initials[i].failed=true;l->initials[i].started=started;}
    /* A browser retry storm repeats one symptom per flow; log it once per 5 s. */
    bool quiet=volume||(signal!=DPI_NONE&&signal_quiet(l,t,signal,now,5000));
    if(!quiet)target_log(signal==DPI_NONE?"prior-preflight":dpi_signal_name(signal),t,now,0);
    if(!l->learn||(t->proto!=6&&t->proto!=17)||(!t->host[0]&&t->variant!=3&&t->variant!=4)||signal==DPI_SYN_SILENT||signal==DPI_SYN_RST)return;
    if(l->job&&l->verify&&signal!=DPI_NONE){
        /* Настоящий отказ важнее фоновой проверки: переключение не ждёт её конца. */
        target_log("verification-preempted",&l->target,now,0);
        for(unsigned i=0;i<DPI_MAX_LEGS;++i){dpi_probe_cancel(&l->probes,i);l->picker.legs[i].used=false;}
        l->job=false;l->baseline=false;l->verify=false;
    }
    if(l->job){
        bool warm_target=dpi_pick_cached(&l->picker,t,now)!=NULL||dpi_pick_host_prior(&l->picker,t,now)!=NULL;
        if(warm_target&&!l->volume&&l->deadline-l->started>700){
            target_log("cold-search-preempted",&l->target,now,0);
            for(unsigned i=0;i<DPI_MAX_LEGS;++i){dpi_probe_cancel(&l->probes,i);l->picker.legs[i].used=false;}
            l->job=false;l->baseline=false;
        }else{
            /* Busy elsewhere: keep applying the winner. One failed user flow
             * is not proof; the next signal after this job re-tests it. */
            if(!quiet&&signal!=DPI_FREEZE&&dpi_pick_cached(&l->picker,t,now))target_log("active-modification-suspect",t,now,0);
            return;}
    }
    for(unsigned i=0;i<LIVE_UDP_SAVED;++i)if(l->udp_saved[i].used&&l->udp_saved[i].trial)return;
    /* A fresh failure invalidates only this exact target, not its subnet/ASN. */
    const struct dpi_cache_entry *cached=dpi_pick_cached(&l->picker,t,now);
    bool warm=cached!=NULL;
    if(!warm&&dpi_pick_cooling(&l->picker,t,now))return;
    struct dpi_recipe known={0},backup={0};struct dpi_mod_history history={0};
    const struct dpi_mod_history *prior=dpi_pick_history(&l->picker,t);
    /* Для медиахоста собственные пробы важнее подсказки от соседней цели. */
    const struct dpi_recipe *prior_recipe=warm?NULL:
        dpi_target_googlevideo(t)&&prior?dpi_pick_exact_prior(&l->picker,t,now):dpi_pick_host_prior(&l->picker,t,now);
    if(prior_recipe&&!dpi_recipe_target_allowed(prior_recipe,t))prior_recipe=NULL;
    if(prior_recipe)known=*prior_recipe;
    if(prior)history=*prior;
    if(cached){known=cached->winner;backup=cached->backup;history=cached->history;}
    l->client_known=false;
    if(t->proto==6&&id)for(unsigned i=0;i<LIVE_STALLED;++i)if(l->stalled[i].used&&l->stalled[i].id==id){
        l->client_packet=l->stalled[i].packet;l->client_known=true;break;}
    bool bulk=signal==DPI_FREEZE;
    /* A stall is only a stall after the freeze threshold, which can reach
     * the whole warm budget. Bulk recovery is timed from detection. */
    l->bulk_symptom_ms=started;
    if(bulk||volume)started=now;
    /* The winner stays applied and is re-tested first. Dropping it up front
     * left every user flow unmodified while a 700 ms search timed out. */
    if(warm&&!dpi_pick_recheck(&l->picker,t,now))return;
    l->escalated=l->warm_timeout=false;l->failed_tcp=0;l->failed_fooling=0;
    l->verify=false;l->bulk=bulk;l->volume=volume;l->volume_unseen_bytes=unseen;l->bulk_known=bulk&&warm?known:(struct dpi_recipe){0};l->bulk_ready=0;l->bulk_known_done=false;l->preflight=false;l->target=*t;l->started=started;l->deadline=started+(volume?10000:bulk?5000:(warm||prior_recipe)?700:10000);l->next=0;l->winner=false;
    dpi_pick_note_class(&l->picker,t,volume?DPI_TCP_1620:signal);
    struct dpi_recipe composed[DPI_MAX_CANDIDATES];
    unsigned count=dpi_compose_target(t,&history,t->variant>=3?DPI_STAGE_UDP:(bulk||volume)?DPI_STAGE_BODY:DPI_STAGE_HANDSHAKE,
        l->client_known?dpi_backend_client_capabilities(&l->client_packet):0,composed);l->count=0;
    /* Re-test the working recipe first, including QUIC. */
    for(unsigned i=0;i<count;++i)if(applicable(l,&composed[i],t))l->candidates[l->count++]=composed[i];
    /* Нет ни точного опыта, ни семьи: самый вероятный по сопоставимой истории
     * (имя, подсеть, класс отказа) идёт первым, если доверие достаточно.
     * Для googlevideo оставляем порядок профиля и собственных проб. */
    if(!known.id&&!l->predict_off&&!dpi_target_googlevideo(t)){
        /* Выученное вне базового пула (например, рецепт, найденный сменой fooling)
         * добавляется к пулу, а не вытесняет его. */
        struct dpi_recipe proposed[DPI_PREDICT_COLLECT_MAX];
        unsigned proposals=dpi_pick_propose(&l->picker,t,proposed,DPI_PREDICT_COLLECT_MAX,now);
        for(unsigned i=0;i<proposals&&l->count<DPI_MAX_CANDIDATES;++i){
            bool present=false;
            for(unsigned j=0;j<l->count;++j)if(dpi_recipe_signature(&l->candidates[j])==dpi_recipe_signature(&proposed[i]))present=true;
            if(!present&&applicable(l,&proposed[i],t))l->candidates[l->count++]=proposed[i];
        }
        dpi_pick_predict(&l->picker,t,l->candidates,l->count,now);
    }
    /* The sibling cancelled after a winner is a candidate, not a proven
     * fallback. Test it first on regression, rather than spending the entire
     * warm budget re-testing the initial recipes that already failed. */
    if(warm&&backup.id&&backup.id!=known.id){
        for(unsigned i=0;i<l->count;++i)if(l->candidates[i].id==backup.id){
            struct dpi_recipe candidate=l->candidates[i];
            memmove(l->candidates+1,l->candidates,i*sizeof(candidate));
            l->candidates[0]=candidate;break;
        }
    }
    if(known.id&&applicable(l,&known,t)){
        unsigned found=l->count;for(unsigned i=0;i<l->count;++i)if(dpi_recipe_signature(&l->candidates[i])==dpi_recipe_signature(&known)){found=i;break;}
        if(found<l->count){memmove(l->candidates+1,l->candidates,found*sizeof(known));l->candidates[0]=known;}
        else {
            /* Learned interactions and explicit priors need not be in the
             * base pool. Keep the bound, replacing its last candidate. */
            unsigned keep=l->count<DPI_MAX_CANDIDATES?l->count:DPI_MAX_CANDIDATES-1;
            memmove(l->candidates+1,l->candidates,keep*sizeof(known));l->candidates[0]=known;l->count=keep+1;
        }
    }
    if((!volume&&!l->count)||now>=l->deadline){if(warm)dpi_pick_pause(&l->picker,t,now);return;}
    l->job=true;l->baseline=false;
    l->direct=(struct dpi_probe_result){0};
    if(http_target(t)||(!warm&&!prior_recipe)){struct dpi_leg direct={.target=*t,.deadline_ms=now+(volume?4200:(warm||prior_recipe)?250:1200),.volume=volume};if(direct.deadline_ms>l->deadline)direct.deadline_ms=l->deadline;
        l->baseline=dpi_probe_start(&l->probes,&direct,l->interface,l->probe_mark|l->probe_route_mark)>=0;
        if(l->baseline)++l->probes_started;
        else{l->job=false;dpi_pick_pause(&l->picker,t,now);
            if(http_target(t)&&!unseen)evidence(l,&direct,&l->direct,volume?DPI_R_TCP_1620_UNVERIFIED:DPI_R_CONTROL_UNAVAILABLE,now);
            l->volume=false;
            target_log("control-unavailable",t,now,0);}}
}
/* Only retry recognized, idempotent handshake requests on their original
 * tuple. No RTP, application datagrams, discovery from a new socket, or
 * comparison of authenticated STUN with an unauthenticated probe. */
static struct udp_saved *udp_save(struct live *l,const struct dpi_nfq_packet *q,
                                  const struct dpi_udp_flow *flow,uint64_t now) {
    struct udp_saved *old=&l->udp_saved[0];
    unsigned index=(unsigned)(flow-l->udp.slots);
    for(unsigned i=0;i<LIVE_UDP_SAVED;++i){struct udp_saved *s=&l->udp_saved[i];
        if(s->used&&s->flow==index&&s->generation==flow->generation)return s;
        if(!s->used||(old->used&&s->started<old->started))old=s;}
    if(q->length>sizeof(old->bytes)||!l->learn)return NULL;
    memset(old,0,sizeof(*old));old->used=true;old->id=q->flow_id;
    old->flow=(uint16_t)index;old->generation=flow->generation;
    old->started=flow->started;old->deadline=flow->started+700;old->mark=q->mark;
    old->target=flow->target;old->length=q->length;memcpy(old->bytes,q->payload,q->length);
    const struct dpi_cache_entry *cached=dpi_pick_cached(&l->picker,&flow->target,now);
    if(cached){old->cached_sent=true;old->recipe=cached->winner;old->observation_generation=cached->observation_generation;}
    return old;
}
static void udp_response(struct live *l,const struct dpi_udp_observation *o,uint64_t now) {
    for(unsigned i=0;i<LIVE_UDP_SAVED;++i){struct udp_saved *s=&l->udp_saved[i];
        if(!s->used||s->flow!=(unsigned)(o->flow-l->udp.slots)||s->generation!=o->flow->generation)continue;
        if((s->trial||s->cached_sent)&&o->success){
            dpi_pick_observed(&l->picker,&s->target,&s->recipe,now);l->state_dirty=true;
            if(s->trial)dpi_pick_record_context(&l->picker,&s->target,&s->recipe,true,true,DPI_STAGE_UDP,0);
            if(s->class_trial&&dpi_recipe_signature(&s->recipe)!=dpi_recipe_signature(&s->class_recipe))
                dpi_pick_discovery_failed(&l->picker,&s->target,&s->class_recipe,now);
            if(s->trial)dpi_pick_discovery_learn(&l->picker,&s->target,&s->recipe,now);
            target_log("udp-correlated-progress",&s->target,now,s->recipe.id);
            printf("event=udp-latency total_ms=%" PRIu64 " proof=transaction-only\n",now-s->started);fflush(stdout);}
        s->used=false;
    }
}
static struct udp_trial_hint *udp_hint(struct live *l,const struct dpi_target *t,uint64_t now,bool create) {
    struct udp_trial_hint *old=&l->udp_hints[0];
    for(unsigned i=0;i<LIVE_UDP_HINTS;++i){struct udp_trial_hint *h=&l->udp_hints[i];
        if(h->used&&h->expires>now&&h->target.family==t->family&&h->target.variant==t->variant&&
           h->target.port==t->port&&h->target.path_epoch==t->path_epoch&&!memcmp(h->target.address,t->address,16))return h;
        if(!h->used||h->expires<old->expires)old=h;
    }
    if(!create)return NULL;
    *old=(struct udp_trial_hint){.used=true,.target=*t,.expires=now+60000};return old;
}
static void udp_tick(struct live *l,uint64_t now) {
    unsigned busy=tcp_trials(l,now);
    for(unsigned i=0;i<DPI_MAX_LEGS;++i)busy+=l->probes.legs[i].stage!=DPI_PROBE_UNUSED;
    for(unsigned i=0;i<LIVE_UDP_SAVED;++i)busy+=l->udp_saved[i].used&&l->udp_saved[i].trial;
    for(unsigned i=0;i<LIVE_UDP_SAVED;++i){struct udp_saved *s=&l->udp_saved[i];if(!s->used)continue;
        struct dpi_udp_flow *f=&l->udp.slots[s->flow];
        if(!f->used||f->generation!=s->generation||f->replied||now>=s->deadline){
            if(s->trial&&busy)--busy;
            if(now>=s->deadline){target_log("udp-learning-exhausted",&s->target,now,0);
                if(s->class_trial){dpi_pick_discovery_failed(&l->picker,&s->target,&s->class_recipe,now);l->state_dirty=true;}
                if(s->prior_trial&&!dpi_pick_cached(&l->picker,&s->target,now)){
                    dpi_pick_invalidate(&l->picker,&s->target,now);l->state_dirty=true;}
                if(s->cached_sent){const struct dpi_cache_entry *cached=dpi_pick_cached(&l->picker,&s->target,now);
                    /* A parallel speculative socket can stay silent while the
                     * same recipe already succeeded on the real voice socket. */
                    if(cached&&cached->winner.id==s->recipe.id&&cached->observation_generation==s->observation_generation){
                        dpi_pick_invalidate(&l->picker,&s->target,now);l->state_dirty=true;}}
                if(s->trial){dpi_pick_pause(&l->picker,&s->target,now);
                    if(s->target.variant==4)(void)udp_hint(l,&s->target,now,true);}}
            s->used=false;continue;}
        if(now-s->started<350||(s->trial&&now-s->sent<(s->target.variant==4?100u:150u)))continue;
        if(s->prior_trial){
            if(dpi_pick_cached(&l->picker,&s->target,now)){s->used=false;continue;}
            dpi_pick_invalidate(&l->picker,&s->target,now);l->state_dirty=true;s->prior_trial=false;
            target_log("udp-retained-prior-failed",&s->target,now,s->recipe.id);
        }
        if(s->cached_sent&&l->job&&l->deadline-l->started>700){
            target_log("cold-search-preempted",&l->target,now,0);
            for(unsigned j=0;j<DPI_MAX_LEGS;++j){if(l->probes.legs[j].stage!=DPI_PROBE_UNUSED&&busy)--busy;
                dpi_probe_cancel(&l->probes,j);l->picker.legs[j].used=false;}
            l->job=false;l->baseline=false;
        }
        if(!s->trial&&(busy>=DPI_MAX_LEGS||dpi_pick_cooling(&l->picker,&s->target,now)))continue;
        if(s->cached_sent){const struct dpi_cache_entry *cached=dpi_pick_cached(&l->picker,&s->target,now);
            if(cached&&(cached->winner.id!=s->recipe.id||cached->observation_generation!=s->observation_generation)){
                s->used=false;continue;}
            dpi_pick_invalidate(&l->picker,&s->target,now);s->cached_sent=false;l->state_dirty=true;
            target_log("udp-active-modification-failed",&s->target,now,s->recipe.id);}
        struct dpi_recipe candidates[DPI_MAX_CANDIDATES];
        unsigned count=dpi_compose_target(&s->target,NULL,DPI_STAGE_UDP,0,candidates);
        while(s->next<count&&candidates[s->next].id==s->recipe.id)++s->next;
        if(s->next>=count){if(s->trial&&busy)--busy;
            if(s->class_trial){dpi_pick_discovery_failed(&l->picker,&s->target,&s->class_recipe,now);l->state_dirty=true;}
            if(s->trial&&s->target.variant==4)(void)udp_hint(l,&s->target,now,true);
            target_log("udp-learning-exhausted",&s->target,now,0);
            s->used=false;dpi_pick_pause(&l->picker,&s->target,now);continue;}
        struct dpi_recipe r=candidates[s->next++];
        int generated=dpi_udp_quic_fake(s->bytes,s->length,&r,&l->batch);
        if(!generated)generated=dpi_backend_build(s->bytes,s->length,&r,&l->batch);
        if(generated<=0||raw_send(l,&l->batch,s->mark)){++l->send_errors;s->used=false;if(s->trial&&busy)--busy;continue;}
        l->generated+=l->batch.count;++l->modified;
        l->batch.count=1;l->batch.packets[0].length=s->length;
        memcpy(l->batch.packets[0].data,s->bytes,s->length);
        if(dpi_packet_checksums(l->batch.packets[0].data,s->length)||raw_send(l,&l->batch,s->mark)){++l->send_errors;s->used=false;if(s->trial&&busy)--busy;continue;}
        if(!s->trial)++busy;
        s->trial=true;s->sent=now;s->recipe=r;
        target_log("udp-original-tuple-trial",&s->target,now,r.id);
    }
}
/* Verify an exact-host prior before exposing the first Initial on a new IP.
 * Held packets are intercepted once, not replayed. At most two flows/three
 * datagrams each; expiry accepts originals and never extends the deadline. */
static int quic_accept_batch(struct live *l,const struct dpi_nfq_packet *q,bool probe,const struct pkt *packet) {
    unsigned count=l->batch.count;
    if(!count||(probe&&!preset_batch_allowed(l,packet,count)))return NF_ACCEPT;
    bool replace=l->batch.drop_original;
    if(replace)--l->batch.count; /* Backend order: fakes, then one replacement. */
    if(l->batch.count&&raw_send(l,&l->batch,q->mark)){++l->send_errors;return NF_ACCEPT;}
    l->batch.count=count;
    if(replace){const struct dpi_generated *original=&l->batch.packets[count-1];
        if(dpi_nfq_replace(&l->queue,q->id,original->data,original->length)){++l->send_errors;return NF_ACCEPT;}}
    if(probe)mark_applied(l,packet);
    ++l->modified;l->generated+=count;
    return replace?DPI_NFQ_DEFER:NF_ACCEPT;
}
static void quic_held_tick(struct live *l,uint64_t now) {
    for(unsigned i=0;i<LIVE_HELD;++i){struct held_hello *h=&l->held[i];if(!h->count||!h->quic)continue;
        const struct dpi_cache_entry *cached=dpi_pick_cached(&l->picker,&h->target,now);
        bool valid=h->session<DPI_QUIC_SESSIONS&&l->quic.sessions[h->session].used&&
            l->quic.sessions[h->session].generation==h->generation;
        if(!cached&&valid&&now-h->started<500)continue;
        struct dpi_recipe recipe={0};if(cached)recipe=cached->winner;
        unsigned count=h->count;h->count=0;
        for(unsigned j=0;j<count;++j){struct held_packet *saved=&h->packets[j];unsigned verdict=NF_ACCEPT;
            struct pkt packet;struct dpi_quic_open opened;
            struct dpi_quic_session *s=valid?&l->quic.sessions[h->session]:NULL;
            if(recipe.count&&s&&!pkt_parse(saved->bytes,saved->q.length,&packet)&&
               !dpi_quic_open(packet.pl,packet.pl_len,&s->client_keys,s->client_expected,&opened)){
                int built=dpi_quic_backend(saved->bytes,saved->q.length,&recipe,&opened,&s->client_keys,s->cut,&l->batch);
                if(built>0)verdict=(unsigned)quic_accept_batch(l,&saved->q,false,&packet);
            }
            if(verdict!=(unsigned)DPI_NFQ_DEFER&&dpi_nfq_verdict(&l->queue,saved->q.id,verdict))stop=1;
        }
        target_log(recipe.count?"prior-first-initial-modified":"prior-preflight-expired",&h->target,now,recipe.id);
        printf("event=prior-hold wait_ms=%" PRIu64 " packets=%u\n",now-h->started,count);fflush(stdout);
    }
}
static bool quic_preflight(struct live *l,uint64_t id,const struct dpi_nfq_packet *q,
                           const struct dpi_quic_name *name,const struct pkt *p,uint64_t now) {
    struct held_hello *h=NULL,*free_slot=NULL;
    for(unsigned i=0;i<LIVE_HELD;++i){struct held_hello *s=&l->held[i];
        if(s->count&&s->quic&&s->id==id)h=s;
        else if(!s->count)free_slot=s;}
    if(!h){
        if(!l->learn||!name->opened||!name->host||!name->host[0]||!free_slot||!name->session)return false;
        struct dpi_target t={.family=p->family,.proto=17,.variant=name->session->version==DPI_QUIC_V1?1:2,
            .port=p->dport,.path_epoch=l->monitor.path_epoch};memcpy(t.address,p->dst,16);strcpy(t.host,name->host);
        if(t.variant!=1||dpi_pick_cached(&l->picker,&t,now)||dpi_pick_cooling(&l->picker,&t,now)||!dpi_pick_host_prior(&l->picker,&t,now))return false;
        signal_event(l,id,&t,DPI_NONE,now,now);
        if(!l->job||l->target.variant!=t.variant||l->target.family!=t.family||
           memcmp(l->target.address,t.address,16)||strcmp(l->target.host,t.host))return false;
        /* One prior test first; a failed prior leaves time for bounded
         * alternative components before the original Initial is exposed. */
        l->preflight=true;h=free_slot;h->quic=true;h->id=id;h->started=now;h->target=t;
        h->session=(uint16_t)(name->session-l->quic.sessions);h->generation=name->session->generation;
    }
    if(h->count==3||q->length>DPI_BACKEND_PACKET){held_release(l,h,NF_ACCEPT);return false;}
    struct held_packet *s=&h->packets[h->count++];s->q=*q;memcpy(s->bytes,q->payload,q->length);s->q.payload=s->bytes;
    return true;
}
static int queued(void *ctx,const struct dpi_nfq_packet *q) {
    struct live *l=ctx;uint64_t now=now_ms();struct pkt packet;
    if(!q->payload||!q->tracked||q->skb_info&NFQA_SKB_GSO||
       (q->captured_length&&q->captured_length!=q->length)||pkt_parse(q->payload,q->length,&packet))return NF_ACCEPT;
    tcp_trace_next(l,q,&packet,now);
    struct pkt probe_packet=packet;
    if(q->ct.complete&&q->ct.original.family==packet.family){
        memcpy(probe_packet.src,q->ct.original.source,16);memcpy(probe_packet.dst,q->ct.original.destination,16);
        probe_packet.sport=q->ct.original.sport;probe_packet.dport=q->ct.original.dport;
    }else if(!q->reply&&q->original_tuple&&q->original_family==packet.family){
        memcpy(probe_packet.src,q->original_source,16);probe_packet.sport=q->original_sport;}
    const struct dpi_recipe *recipe=dpi_probe_recipe(&l->probes,&probe_packet);
    if(!recipe&&l->bg.running&&((q->mark|q->ct.mark)&l->probe_mark)){recipe=dpi_probe_recipe(&l->bg.probes,&probe_packet);
        if(recipe&&!preset_take_packets(&l->bg,1))return NF_ACCEPT;}
    bool probe=recipe!=NULL||(q->mark&l->probe_mark)!=0||(q->ct.mark&l->probe_mark)!=0;
    struct dpi_hello_name name={0};struct dpi_quic_name quic={0};uint64_t id=q->flow_id;
    if(packet.proto==17){
        const uint8_t *source=q->original_tuple?q->original_source:q->reply?packet.dst:packet.src;
        uint64_t owner=dpi_tag_hash(source,16,packet.family);
        /* The first held/dropped packet may have an unconfirmed conntrack ID.
         * Confirmed replies can carry a different ID. Zero-CID QUIC therefore
         * uses the validated original client tuple, not conntrack identity. */
        uint8_t tuple[20];memcpy(tuple,q->reply?packet.src:packet.dst,16);
        uint16_t client_port=q->original_tuple?q->original_sport:q->reply?packet.dport:packet.sport;
        uint16_t remote_port=q->reply?packet.sport:packet.dport;
        tuple[16]=(uint8_t)(client_port>>8);tuple[17]=(uint8_t)client_port;
        tuple[18]=(uint8_t)(remote_port>>8);tuple[19]=(uint8_t)remote_port;
        uint64_t transport=dpi_tag_hash(tuple,sizeof(tuple),owner);
        struct dpi_udp_observation udp;
        if(dpi_udp_observe(&l->udp,owner,transport,&packet,q->reply,l->monitor.path_epoch,now,&udp)){
            if(q->reply){if(!probe)udp_response(l,&udp,now);return NF_ACCEPT;}
            struct udp_saved *saved=probe?NULL:udp_save(l,q,udp.flow,now);
            if(!recipe&&!probe){const struct dpi_cache_entry *c=dpi_pick_cached(&l->picker,&udp.flow->target,now);if(c)recipe=&c->winner;}
            /* After an old tuple failed, test one candidate BEFORE the first
             * original on the next tuple. Later fakes cannot undo a sticky DPI
             * decision. This is bounded exploration, not a learned winner. */
            struct dpi_recipe first_trial={0};
            bool retained_trial=false,class_trial=false;
            if(!recipe&&saved&&!saved->trial&&udp.flow->started==now){
                const struct dpi_recipe *retained=dpi_pick_exact_prior(&l->picker,&udp.flow->target,now);
                if(retained&&!dpi_recipe_target_allowed(retained,&udp.flow->target))retained=NULL;
                const struct dpi_recipe *class_prior=retained?NULL:dpi_pick_discovery_prior(&l->picker,&udp.flow->target,now);
                if(class_prior&&!dpi_recipe_target_allowed(class_prior,&udp.flow->target))class_prior=NULL;
                struct udp_trial_hint *hint=udp_hint(l,&udp.flow->target,now,false);
                if((retained||class_prior)&&!hint)hint=udp_hint(l,&udp.flow->target,now,true);
                unsigned busy=tcp_trials(l,now);
                for(unsigned i=0;i<DPI_MAX_LEGS;++i)busy+=l->probes.legs[i].stage!=DPI_PROBE_UNUSED;
                for(unsigned i=0;i<LIVE_UDP_SAVED;++i)busy+=l->udp_saved[i].used&&l->udp_saved[i].trial;
                if(hint&&busy<DPI_MAX_LEGS&&(!hint->last||now-hint->last>=100)){
                    struct dpi_recipe candidates[DPI_MAX_CANDIDATES];
                    unsigned count=dpi_compose_target(&udp.flow->target,NULL,DPI_STAGE_UDP,0,candidates);
                    if(retained&&hint->next==0&&dpi_backend_supported(retained,17)){
                        first_trial=*retained;retained_trial=true;++hint->next;
                    }else if(class_prior&&hint->next==0&&dpi_backend_supported(class_prior,17)){
                        unsigned lane=udp.flow->target.family==6?1:0;
                        if(!l->discovery_trial_ms[lane]||now-l->discovery_trial_ms[lane]>=100){
                            first_trial=*class_prior;class_trial=true;
                            ++hint->next;l->discovery_trial_ms[lane]=now;
                        }
                    }else if(count)first_trial=candidates[hint->next++%count];
                    if(first_trial.id){recipe=&first_trial;hint->last=now;}
                }
            }
            if(!recipe||!recipe->count||!dpi_recipe_target_allowed(recipe,&udp.flow->target))return NF_ACCEPT;
            int built=dpi_udp_quic_fake(q->payload,q->length,recipe,&l->batch);
            if(!built)built=dpi_backend_build(q->payload,q->length,recipe,&l->batch);
            if(built<=0)return NF_ACCEPT;
            if(raw_send(l,&l->batch,q->mark)){++l->send_errors;return NF_ACCEPT;}
            if(saved){saved->cached_sent=!first_trial.id;saved->recipe=*recipe;
                if(first_trial.id){saved->trial=true;saved->sent=now;
                    saved->prior_trial=retained_trial;saved->class_trial=class_trial;
                    if(class_trial)saved->class_recipe=first_trial;
                    target_log(saved->class_trial?"udp-discovery-class-trial":saved->prior_trial?"udp-retained-prior-trial":"udp-first-packet-trial",&saved->target,now,recipe->id);}}
            if(probe)dpi_probe_applied(&l->probes,&probe_packet);
            ++l->modified;l->generated+=l->batch.count;return NF_ACCEPT;
        }
        (void)dpi_quic_feed(&l->quic,owner,transport,&packet,q->reply,now,&quic);
        if(quic.session)id=(UINT64_C(1)<<63)|quic.session->generation;
        if(!probe&&!q->reply&&quic.host&&quic.host[0]){
            dpi_monitor_name(&l->monitor,id,quic.host);dpi_monitor_variant(&l->monitor,id,quic.session->version==DPI_QUIC_V1?1:2);}
        if(!probe&&q->reply&&quic.correlated_reply)preset_outcome(l,id,true,now);
        if(!probe&&((!q->reply&&quic.opened)||(q->reply&&quic.correlated_reply)))
            dpi_monitor_packet(&l->monitor,id,q->reply,q->payload,q->length,now,signal_event,l);
        if(!probe&&!q->reply&&quic.host&&quic.host[0]){
            dpi_monitor_name(&l->monitor,id,quic.host);dpi_monitor_variant(&l->monitor,id,quic.session->version==DPI_QUIC_V1?1:2);}
        if(!probe&&!q->reply&&quic.session)remember_initial(l,id,q,&packet,&quic,now);
        if(!probe&&!q->reply&&quic.session&&quic_preflight(l,id,q,&quic,&packet,now))return DPI_NFQ_DEFER;
    }else{
        if(!q->reply&&dpi_hello_feed(&l->hellos,id,&packet,now,&name)&&!probe){
            dpi_monitor_name(&l->monitor,id,name.host);
            if(name.record)dpi_monitor_tls(&l->monitor,id);
        }
        if(!probe)remember(l,q,&packet,name.host,now);
        if(!probe&&q->reply&&packet.pl_len>=64){preset_outcome(l,id,true,now);applied_reply(l,id,now);} /* ServerHello, not a 7-byte alert */
        if(!probe){if(q->ct.counters)dpi_monitor_counter(&l->monitor,id,q->reply,q->reply?q->ct.reply_packets:q->ct.original_packets);
            dpi_monitor_packet(&l->monitor,id,q->reply,q->payload,q->length,now,signal_event,l);}
    }
    if(q->reply)return NF_ACCEPT;
    if(packet.proto==17&&!quic.opened)return NF_ACCEPT;
    struct held_hello *tcp_held=NULL;
    if(packet.proto==6){
        if(!probe||(recipe&&recipe->count)){
            struct held_hello *free_slot,*existing=find_held_tcp(l,id,&free_slot);
            if(!existing&&!name.continuation&&tcp_record_length(&packet)>packet.pl_len){
                int verdict=tcp_prefix_emit(l,q,&packet,recipe,probe?&probe_packet:NULL,now);
                if(verdict>=0)return verdict;
            }
            tcp_held=hold_tcp(l,q,&packet,&name,existing,free_slot,now);
        }
        if(tcp_held){
            if(!name.record||!held_tcp_covers(tcp_held,&name))return DPI_NFQ_DEFER;
        }else if(!name.record||packet.kind!=PL_TLS_CH||packet.seq!=name.sequence||
                 packet.pl_len<name.record_length)return NF_ACCEPT;
    }
    const char *host=packet.proto==17?quic.host:name.host;
    int preset=-1;
    if(!recipe&&!probe&&host&&host[0]){struct dpi_target t={.family=packet.family,.proto=packet.proto,.port=packet.dport,.path_epoch=l->monitor.path_epoch};
        if(quic.session)t.variant=quic.session->version==DPI_QUIC_V1?1:2;
        memcpy(t.address,packet.dst,16);strcpy(t.host,host);const struct dpi_cache_entry *cached=dpi_pick_cached(&l->picker,&t,now);
        if(cached)recipe=&cached->winner;
        else if((recipe=preset_candidate(l,&t,now,&preset))!=NULL){
            if(!recipe->count)preset_flow(l,id,host,(unsigned)preset,now);
        }
        /* SNI can precede the end of a fragmented ClientHello. Reserving the
         * one-shot trial before assembly lost its recipe on the last piece. */
        else if(l->learn&&packet.proto==6){
            bool family_trial=false;
            if(tcp_trial_room(l,now)){
                recipe=dpi_pick_trial(&l->picker,&t,now);
                if(!recipe){const struct dpi_recipe *candidate=dpi_pick_family_candidate(&l->picker,&t,now);
                    if(candidate&&dpi_recipe_target_allowed(candidate,&t)&&dpi_backend_client_supported(candidate,&packet)){
                        recipe=dpi_pick_family_trial(&l->picker,&t,now);family_trial=recipe!=NULL;
                    }
                }
            }
            if(family_trial)l->family_flow=id;
            if(recipe)target_log(family_trial?"tcp-family-first-trial":"tcp-retained-prior-trial",&t,now,recipe->id);
        }
        if(recipe&&!dpi_recipe_target_allowed(recipe,&t))recipe=NULL;
    }
    if(!probe&&recipe&&recipe->count&&packet.proto==6&&!dpi_backend_client_supported(recipe,&packet)){
        if(name.record&&host&&host[0]){
            struct dpi_target t={.family=packet.family,.proto=6,.port=packet.dport,.path_epoch=l->monitor.path_epoch};
            memcpy(t.address,packet.dst,16);strcpy(t.host,host);
            target_log("client-modification-inapplicable",&t,now,recipe->id);
            signal_event(l,id,&t,DPI_TLS_SILENT,now,now);
        }
        recipe=NULL;
    }
    if(tcp_held)return held_tcp_emit(l,tcp_held,&packet,&name,recipe,now,probe?&probe_packet:NULL,preset);
    if(!recipe||!recipe->count)return NF_ACCEPT;
    int generated=packet.proto==17?dpi_quic_backend(q->payload,q->length,recipe,quic.opened,quic.session?&quic.session->client_keys:NULL,quic.cut,&l->batch):dpi_backend_build(q->payload,q->length,recipe,&l->batch);
    if(!probe&&l->trace_budget&&host&&host[0]){
        --l->trace_budget;printf("event=client-mod host=%s recipe=%u flow=%" PRIu64 " action=%s payload=%zu kind=%u record=%zu cut=%zu\n",
            host,recipe->id,id,generated>0?"modify":"pass",packet.pl_len,packet.kind,name.record_length,name.cut);fflush(stdout);
    }
    if(generated<0){++l->unsupported;return NF_ACCEPT;}if(!generated)return NF_ACCEPT;
    if(packet.proto==17){
        uint64_t modified=l->modified;
        int verdict=quic_accept_batch(l,q,probe,&probe_packet);
        if(preset>=0&&l->modified!=modified)preset_flow(l,id,host,(unsigned)preset,now);
        return verdict;
    }
    if(probe&&!preset_batch_allowed(l,&probe_packet,l->batch.count))return NF_ACCEPT;
    if(raw_send(l,&l->batch,q->mark)){++l->send_errors;return NF_ACCEPT;}
    if(probe)mark_applied(l,&probe_packet);
    else if(preset>=0)preset_flow(l,id,host,(unsigned)preset,now);
    else note_applied(l,id,&packet,host,recipe,now);
    ++l->modified;l->generated+=l->batch.count;return l->batch.drop_original?NF_DROP:NF_ACCEPT;
}
static void round_start(struct live *l,uint64_t now) {
    if(l->job&&l->bulk_ready)bulk_publish(l,now);
    if(!l->job||l->baseline||l->winner||active(l)||l->bulk_ready)return;
    for(unsigned i=0;i<LIVE_UDP_SAVED;++i)if(l->udp_saved[i].used&&l->udp_saved[i].trial)return;
    if(l->volume&&(now>=l->deadline||l->next>=l->count)){
        /* Bound the search even when no recipe applies. The negative result
         * is for this exact target and path, not a forever/ASN ban. */
        struct dpi_leg control={.target=l->target,.volume=true};
        struct dpi_cache_entry *c=dpi_pick_slot(&l->picker,&l->target);
        c->winner=c->backup=(struct dpi_recipe){0};c->confirmed=false;
        c->expires_ms=c->learned_until_ms=c->trial_started_ms=0;
        dpi_pick_pause(&l->picker,&l->target,now);
        evidence(l,&control,&l->direct,DPI_R_TCP_1620,now);
        target_log("tcp-1620-no-bypass",&l->target,now,0);
        bulk_stop(l);return;
    }
    if(dpi_probe_http_complete(&l->direct)&&(now>=l->deadline||l->next>=l->count)){
        stop_http_control(l,&l->target,now,true);return;
    }
    /* A failed warm round continues as a cold search of the remaining
     * candidates instead of exposing the target for a 60 s pause. */
    if(l->next&&(l->next<l->count||l->warm_timeout)&&l->deadline-l->started<=700&&!l->escalated&&!l->preflight&&!l->bulk&&l->target.proto==6&&l->learn){
        l->escalated=true;l->deadline=l->started+10000;target_log("warm-escalated",&l->target,now,0);
        /* Detection already spent most of the warm budget; a timed-out first
         * round, which holds the current winner, gets a full cold slice. */
        if(l->warm_timeout)l->next=0;}
    if(now>=l->deadline||l->next>=l->count){target_log("learning-exhausted",&l->target,now,0);
        if(l->bulk&&l->bulk_known.id){dpi_pick_pause(&l->picker,&l->target,now);target_log("bulk-keep-unproven",&l->target,now,l->bulk_known.id);}
        else{
            /* Проверка рецепта семьи не прошла: имя откатывается на точный ключ. */
            if(l->verify)dpi_pick_invalidate(&l->picker,&l->target,now);
            dpi_pick_exhausted(&l->picker,&l->target,now);
        }
        l->state_dirty=true;l->job=false;l->verify=false;return;}
    struct dpi_leg legs[DPI_MAX_LEGS];unsigned remaining=l->count-l->next;
    unsigned busy=tcp_trials(l,now);if(busy>=DPI_MAX_LEGS)return;
    if(remaining>DPI_MAX_LEGS-busy)remaining=DPI_MAX_LEGS-busy;
    if(l->preflight&&!l->next)remaining=1;
    int count=dpi_pick_begin(&l->picker,&l->target,l->deadline-l->started>700,l->started,now,l->candidates+l->next,remaining,legs);
    if(count<=0){if(l->volume)return;target_log("learning-deferred",&l->target,now,0);l->job=false;return;}
    for(int i=0;i<count;++i){struct dpi_leg leg=legs[i];leg.volume=l->volume;
        unsigned slice=l->volume?2700u:l->preflight?250u:l->deadline-l->started<=700?(l->next?250u:700u):1500u;
        if(leg.deadline_ms>now+slice)leg.deadline_ms=now+slice;
        if(leg.deadline_ms>l->deadline)leg.deadline_ms=l->deadline;
        if(dpi_probe_start(&l->probes,&leg,l->interface,l->probe_mark|l->probe_route_mark)<0){struct dpi_probe_result fail={0};(void)dpi_pick_result(&l->picker,leg.id,&fail,now);}
        else{
            for(unsigned j=0;j<DPI_MAX_LEGS;++j)if(l->picker.legs[j].used&&l->picker.legs[j].id==leg.id)
                l->picker.legs[j].deadline_ms=leg.deadline_ms;
            ++l->probes_started;target_log("probe-start",&leg.target,now,leg.recipe.id);
        }}
    l->next+=(unsigned)count;
}
static void pending(struct live *l,uint64_t now) {
    if(!l->learn||l->job)return;
    for(unsigned i=0;i<LIVE_STALLED;++i){struct stalled *s=&l->stalled[i];
        if(!s->used||!s->failed||now<s->started||now-s->started>=10000||
           dpi_pick_cooling(&l->picker,&s->target,now)||dpi_pick_cached(&l->picker,&s->target,now))continue;
        signal_event(l,s->id,&s->target,DPI_TLS_SILENT,s->started,now);
        if(l->job)return;
    }    for(unsigned i=0;i<LIVE_INITIALS;++i){struct initial_saved *s=&l->initials[i];
        if(!s->used||!s->failed||!s->target.host[0]||now<s->started||now-s->started>=10000||
           dpi_pick_cooling(&l->picker,&s->target,now)||dpi_pick_cached(&l->picker,&s->target,now))continue;
        signal_event(l,s->id,&s->target,DPI_QUIC_SILENT,s->started,now);if(l->job)return;
    }
}

static int watch_packet(void *ctx,const struct dpi_nfq_packet *q){
    struct live *l=ctx;
    if(!q->tracked||(q->mark&l->probe_mark)||(q->ct.mark&l->probe_mark)||
       (q->mark&l->raw.skip_mark)==l->raw.skip_mark)return NF_ACCEPT;
    struct pkt p;
    if(pkt_parse_headers(q->payload,q->length,&p)||p.proto!=6){++l->headers_rejected;return NF_ACCEPT;}
    const struct dpi_target *t=dpi_monitor_target(&l->monitor,q->flow_id);
    if(t&&l->watch_active&&dpi_probe_resource_known(&l->probes,t))remember(l,q,&p,t->host,now_ms());
    if(q->ct.counters)dpi_monitor_counter(&l->monitor,q->flow_id,q->reply,q->reply?q->ct.reply_packets:q->ct.original_packets);
    if(dpi_monitor_headers(&l->monitor,q->flow_id,q->reply,&p,now_ms(),signal_event,l)>0)++l->headers_seen;
    return NF_ACCEPT;
}
static int number(const char *s,uint32_t *out) {char *end;errno=0;unsigned long n=strtoul(s,&end,0);if(errno||!*s||*end||n>UINT32_MAX)return -1;*out=(uint32_t)n;return 0;}
static int limit(const char *s,uint64_t *out) {char *end;errno=0;unsigned long long n=strtoull(s,&end,0);if(errno||!*s||*end||*s=='-')return -1;*out=n;return 0;}
/* Release deferred verdicts before discarding the matching flow state. Neither
 * a path change nor an explicit forget rebinds the NFQUEUE sockets. */
static void reset_learning(struct live *l,uint32_t epoch) {
    for(unsigned i=0;i<LIVE_HELD;++i)if(l->held[i].count)held_release(l,&l->held[i],NF_ACCEPT);
    bg_reset(&l->bg,now_ms());memset(l->bg_flows,0,sizeof(l->bg_flows));
    bulk_stop(l);
    struct dpi_detector_config config=l->monitor.config;
    dpi_monitor_free(&l->monitor);dpi_picker_reset(&l->picker); /* пределы памяти из настройки сохраняются */
    dpi_monitor_init(&l->monitor,epoch);l->monitor.config=config;
#define CLEAR(field) memset(&l->field,0,sizeof(l->field))
    CLEAR(held);CLEAR(applied);CLEAR(applied_ids);CLEAR(stalled);CLEAR(hellos);CLEAR(quic);CLEAR(initials);
    CLEAR(udp);CLEAR(udp_saved);CLEAR(udp_hints);CLEAR(discovery_trial_ms);
    CLEAR(syn_tag);CLEAR(syn_log_ms);CLEAR(signal_tag);CLEAR(signal_log_ms);
#undef CLEAR
    l->verify=l->baseline=l->winner=l->preflight=l->bulk=l->client_known=l->escalated=l->warm_timeout=false;
    l->count=l->next=0;l->failed_tcp=0;l->failed_fooling=0;l->state_dirty=false;
    l->state_due_ms=0;
}
static void checkpoint_tick(struct live *l,uint64_t now,uint64_t wall) {
    if(!l->state||!l->state_dirty||now<l->state_next_ms)return;
    if(!l->state_due_ms)l->state_due_ms=now?now:1;
    /* Save before starting pending work. A continuous stream of new flows
     * cannot postpone a due snapshot forever, even if no idle turn occurs. */
    if((l->job||active(l)||dpi_migration_active(&l->migrations))&&now<l->state_due_ms+10000)return;
    if(dpi_state_save(l->state,&l->picker,now,wall)){
        perror("state save");l->state_next_ms=now+5000;
    }else{
        l->state_dirty=false;l->state_next_ms=now+300000;
        printf("event=state-saved epoch=%u\n",l->monitor.path_epoch);fflush(stdout);
    }
    l->state_due_ms=0;
}
/* Private socketpair from the supervising adapter; never enabled by standalone. */
static int panel_command(struct live *l,int fd) {
    char op;
    if(read(fd,&op,1)!=1)return -1;
    if(op=='I'){
        /* Legacy helpers scan four integers and ignore the rest of the line. */
        char json[BG_JSON_CAP];
        int n=bg_json(&l->bg,json,sizeof(json));if(n<0||(size_t)n>=sizeof(json))return -1;
        return dprintf(fd,"%" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %s\n",
            l->queue.received,l->watch.received,l->queue.verdicts+l->watch.verdicts,l->probes_started+l->bg.started,json);
    }
    else if(op=='F'){
        if(dpi_migration_active(&l->migrations))return dprintf(fd,"busy\n");
        else if(l->state && unlink(l->state)<0 && errno!=ENOENT)return dprintf(fd,"error\n");
        else{reset_learning(l,l->monitor.path_epoch);return dprintf(fd,"ok\n");}
    }
    return -1;
}
static void reload_path(struct live *l) {
    if(dpi_migration_active(&l->migrations))return; /* Allow guarded rollback to finish. */
    path_pending=0;
    if(!l->path_file)return;
    struct dpi_path path;
    if(dpi_path_read(l->path_file,&path)){perror("path state");printf("event=path-rejected\n");fflush(stdout);return;}
    const char *current=l->interface?l->interface:"";
    if(path.epoch==l->monitor.path_epoch){
        printf("event=%s epoch=%u\n",strcmp(current,path.interface)?"path-rejected":"path-unchanged",path.epoch);fflush(stdout);return;
    }
    struct dpi_raw raw;
    if(dpi_raw_open(&raw,l->raw.skip_mark,path.interface[0]?path.interface:NULL)){
        perror("path raw sockets");printf("event=path-rejected\n");fflush(stdout);return;
    }
    unsigned cancelled=0;
    for(unsigned i=0;i<DPI_MAX_LEGS;++i)cancelled+=l->probes.legs[i].stage!=DPI_PROBE_UNUSED;
    reset_learning(l,path.epoch);
    dpi_raw_close(&l->raw);l->raw=raw;l->path=path;l->interface=l->path.interface[0]?l->path.interface:NULL;
    printf("event=path-changed epoch=%u interface=%s cancelled_probes=%u\n",path.epoch,path.interface[0]?path.interface:"-",cancelled);fflush(stdout);
}
int main(int argc,char **argv) {
    static struct live l;static _Alignas(8) uint8_t buffer[DPI_NFQ_BUFFER];
    uint32_t queue=0,watch=0,epoch=1,skip=0,probe=0,queue_length=DPI_NFQ_QUEUE_LEN;uint64_t cache_limit=0,family_limit=0,predict_limit=0;bool strict=false;int panel=-1;const char *ca=NULL,*seed=NULL,*seed_ip=NULL,*mods=NULL,*priors=NULL,*resources[4];unsigned resource_count=0;uint32_t seed_port=443;uint8_t seed_proto=6,seed_variant=0;
    uint32_t preset_hours=6;const char *preset_file=NULL;
    for(int i=1;i<argc;++i){
        if(!strcmp(argv[i],"--panel-fd3")){
            struct sockaddr_storage peer;socklen_t len=sizeof(peer);
            if(getpeername(3,(struct sockaddr *)&peer,&len)||peer.ss_family!=AF_UNIX){
                fprintf(stderr,"panel requires an inherited Unix socket on fd 3\n");return 2;}
            panel=3;continue;
        }
        if(!strcmp(argv[i],"--learn")){l.learn=true;continue;}
        if(!strcmp(argv[i],"--watch-active")){l.watch_active=true;continue;}
        if(!strcmp(argv[i],"--strict")){strict=true;continue;}
        if(i+1==argc){fprintf(stderr,"missing option value\n");return 2;}
        const char *key=argv[i++],*value=argv[i];
        if(!strcmp(key,"--queue")){if(number(value,&queue)||queue>65535)return 2;}
        else if(!strcmp(key,"--queue-len")){if(number(value,&queue_length)||!queue_length||queue_length>1048576)return 2;}
        else if(!strcmp(key,"--cache-limit")){if(limit(value,&cache_limit))return 2;}
        else if(!strcmp(key,"--family-limit")){if(limit(value,&family_limit))return 2;}
        else if(!strcmp(key,"--predict-limit")){if(limit(value,&predict_limit))return 2;}
        else if(!strcmp(key,"--watch-queue")){if(number(value,&watch)||!watch||watch>65535)return 2;}
        else if(!strcmp(key,"--skip-mark")){if(number(value,&skip))return 2;}
        else if(!strcmp(key,"--probe-mark")){if(number(value,&probe))return 2;}
        else if(!strcmp(key,"--probe-route-mark")){if(number(value,&l.probe_route_mark))return 2;}
        else if(!strcmp(key,"--epoch")){if(number(value,&epoch))return 2;}
        else if(!strcmp(key,"--path-file"))l.path_file=value;
        else if(!strcmp(key,"--preset-hours")){if(number(value,&preset_hours)||preset_hours>168)return 2;}
        else if(!strcmp(key,"--preset-domains"))preset_file=value;
        else if(!strcmp(key,"--pid-file"))l.pid_file=value;
        else if(!strcmp(key,"--interface"))l.interface=value;
        else if(!strcmp(key,"--ca"))ca=value;
        else if(!strcmp(key,"--state"))l.state=value;
        else if(!strcmp(key,"--priors"))priors=value;
        else if(!strcmp(key,"--probe-resource")){if(resource_count==4)return 2;resources[resource_count++]=value;}
        else if(!strcmp(key,"--mods"))mods=value;
        else if(!strcmp(key,"--transport")){if(!strcmp(value,"tcp")){seed_proto=6;seed_variant=0;}
            else if(!strcmp(value,"quic1")){seed_proto=17;seed_variant=1;}
            else if(!strcmp(value,"quic2")){seed_proto=17;seed_variant=2;}
            else if(!strcmp(value,"stun")){seed_proto=17;seed_variant=3;}else return 2;}
        else if(!strcmp(key,"--seed-host"))seed=value;
        else if(!strcmp(key,"--seed-ip"))seed_ip=value;
        else if(!strcmp(key,"--seed-port")){if(number(value,&seed_port)||!seed_port||seed_port>65535)return 2;}
        else{fprintf(stderr,"unknown option %s\n",key);return 2;}
    }
    if(!queue||watch==queue||(l.watch_active&&(!watch||!resource_count))||!skip||!probe||(skip&probe)||!epoch||(seed&&!seed_ip)||(!seed&&seed_ip)||(mods&&!seed)){
        fprintf(stderr,"usage: steer-dpi-live --queue N --skip-mark MASK --probe-mark MASK [--learn] [--interface IFACE] [--queue-len N] [--strict] [--cache-limit N] [--family-limit N] [--predict-limit N] [--ca FILE] [--epoch N] [--path-file FILE]\n");return 2;}
    l.predict_off=getenv("STEER_DPI_NO_PREDICT")!=NULL;
    const char *trace=getenv("STEER_DPI_TRACE");if(trace&&(number(trace,&l.trace_budget)||l.trace_budget>256))return 2;
    if(l.path_file){if(dpi_path_read(l.path_file,&l.path)){perror("initial path state");return 2;}
        epoch=l.path.epoch;l.interface=l.path.interface[0]?l.path.interface:NULL;}
    l.probe_mark=probe;l.queue.fd=l.watch.fd=-1;l.migrations.fd=-1;l.raw.ipv4=l.raw.ipv6=-1;
    dpi_monitor_init(&l.monitor,epoch);dpi_picker_init(&l.picker);
    if(!dpi_picker_set_limits(&l.picker,cache_limit,family_limit,predict_limit)){fprintf(stderr,"memory limits: at least %u or 0 for no limit\n",DPI_LIMIT_MIN);return 2;}
    if(l.state){int loaded=dpi_state_load(l.state,&l.picker,epoch,now_ms(),wall_ms());
        if(loaded<0){perror("state load");printf("event=state-rejected\n");}
        else printf("event=state-loaded entries=%d\n",loaded);}
    if(priors){int loaded=dpi_state_load(priors,&l.picker,epoch,now_ms(),wall_ms());
        if(loaded<0){perror("prior import");return 1;}
        l.state_dirty=loaded>0;printf("event=priors-loaded entries=%d\n",loaded);}
    if(dpi_probes_init(&l.probes,ca)){fprintf(stderr,"TLS trust initialization failed\n");return 1;}
    for(unsigned i=0;i<resource_count;++i)if(dpi_probe_resource_add(&l.probes,resources[i])){
        fprintf(stderr,"invalid probe resource\n");dpi_probes_close(&l.probes);return 2;}
    if(bg_init(&l.bg,&l.probes,preset_file,l.learn?preset_hours:0)){perror("preset domains");return 2;}
    l.bg.resolve_bin=getenv("RECHECK_RESOLVE_BIN");
    l.bg.resolve_spec=getenv("RECHECK_RESOLVE_SPEC");
    l.bg.resolve_state=getenv("RECHECK_RESOLVE_STATE_DIR");
    if(dpi_raw_open(&l.raw,skip,l.interface)){perror("raw sockets");dpi_probes_close(&l.probes);return 1;}
    if(dpi_nfq_open_ex(&l.queue,(uint16_t)queue,65535,queue_length,!strict)){perror("NFQUEUE");dpi_raw_close(&l.raw);dpi_probes_close(&l.probes);return 1;}
    printf("event=queue-mode mode=%s cache_limit=%" PRIu64 " family_limit=%" PRIu64 " predict_limit=%" PRIu64 "\n",strict?"strict":"fail-open",cache_limit,family_limit,predict_limit);fflush(stdout);
    if(watch){
        if(dpi_nfq_open_range(&l.watch,(uint16_t)watch,128)){perror("header NFQUEUE");dpi_nfq_close(&l.queue);dpi_raw_close(&l.raw);dpi_probes_close(&l.probes);return 1;}
        l.monitor.config.freeze_packets_min=8;l.monitor.config.freeze_packets_max=64;
        l.monitor.config.freeze_bytes_min=16384;l.monitor.config.freeze_bytes_max=49152;
        l.monitor.config.tcp_1620=true;
        l.monitor.config.tcp_1620_check=l.watch_active&&l.learn;
    }
    /* Source-port changes before handshake confirmation are rejected by real
     * peers, even when an independent fixture accepts them. Keep the actor
     * diagnostic-only until endpoint capability and connection restart exist. */
    const char *migration=getenv("RECHECK_EXPERIMENTAL_QUIC_MIGRATION");
    if(migration&&!strcmp(migration,"1")&&dpi_migration_open(&l.migrations))
        perror("QUIC migration unavailable");
    signal(SIGINT,stopping);signal(SIGTERM,stopping);signal(SIGPIPE,SIG_IGN);
    signal(SIGHUP,path_signal);
    printf("event=ready queue=%u fixed_bytes=%zu\n",queue,sizeof(l)+sizeof(buffer));fflush(stdout);
    int exit_code=0;
    bool pid_written=false;
    if(l.pid_file){if(dpi_pid_write(l.pid_file)){perror("PID identity");stop=1;exit_code=1;}else pid_written=true;}
    if(l.path_file)path_pending=1; /* Close the startup publication/signal race. */
    if(seed){struct dpi_target t={.family=strchr(seed_ip,':')?6:4,.proto=seed_proto,.variant=seed_variant,.port=(uint16_t)seed_port,.path_epoch=epoch};
        if(strlen(seed)>=sizeof(t.host)||inet_pton(t.family==4?AF_INET:AF_INET6,seed_ip,t.address)!=1){stop=1;exit_code=2;}
        else{if(seed_variant<3)strcpy(t.host,seed);uint64_t now=now_ms();
            if(mods){struct dpi_recipe r;
                if(dpi_recipe_parse(mods,&r)||!dpi_backend_supported(&r,t.proto)){stop=1;exit_code=2;}
                else{struct dpi_cache_entry seeded={.used=true,.target=t,.winner=r,.expires_ms=now+60000};dpi_pick_restore(&l.picker,&seeded);target_log("explicit-modifications",&t,now,r.id);}}
            else signal_event(&l,0,&t,t.proto==17?DPI_QUIC_SILENT:DPI_TLS_SILENT,now,now);}}
    while(!stop){
        if(path_pending)reload_path(&l);
        struct pollfd fds[5+DPI_MAX_LEGS]={{.fd=l.queue.fd,.events=POLLIN}};
        fds[1+DPI_MAX_LEGS]=(struct pollfd){.fd=l.migrations.fd,.events=POLLIN};
        fds[2+DPI_MAX_LEGS]=(struct pollfd){.fd=l.watch.fd,.events=POLLIN};
        for(unsigned i=0;i<DPI_MAX_LEGS;++i)fds[i+1]=(struct pollfd){.fd=l.probes.legs[i].fd,.events=l.probes.legs[i].events};
        fds[3+DPI_MAX_LEGS]=(struct pollfd){.fd=panel,.events=POLLIN};
        fds[4+DPI_MAX_LEGS]=(struct pollfd){.fd=l.bg.probes.legs[0].fd,.events=l.bg.probes.legs[0].events};
        int ret=poll(fds,5+DPI_MAX_LEGS,dpi_probes_timeout(&l.bg.probes,dpi_probes_timeout(&l.probes,20)));if(ret<0){if(errno==EINTR)continue;perror("poll");exit_code=1;break;}
        if(fds[3+DPI_MAX_LEGS].revents && panel_command(&l,panel)<0){close(panel);panel=-1;}
        /* Prefix and header queues can become ready together. Drain at most
         * the queue bound before headers so a reply counter does not mistake
         * queued prefix packets for lost observations. */
        if(fds[0].revents&POLLIN){for(unsigned batch=0;batch<16;++batch){int read=dpi_nfq_read(&l.queue,buffer,sizeof(buffer),queued,&l);
            if(read<0){perror("NFQUEUE read");exit_code=1;break;}if(!read)break;}
            if(exit_code)break;}
        if(fds[0].revents&(POLLERR|POLLHUP|POLLNVAL)){fprintf(stderr,"NFQUEUE unavailable\n");exit_code=1;break;}
        if(fds[2+DPI_MAX_LEGS].revents&POLLIN){for(unsigned batch=0;batch<16;++batch){int read=dpi_nfq_read(&l.watch,buffer,sizeof(buffer),watch_packet,&l);
            if(read<0){perror("header NFQUEUE read");exit_code=1;break;}if(!read)break;}
            if(exit_code)break;}
        if(fds[2+DPI_MAX_LEGS].revents&(POLLERR|POLLHUP|POLLNVAL)){fprintf(stderr,"header NFQUEUE unavailable\n");exit_code=1;break;}
        uint64_t now=now_ms();
        held_tcp_expire(&l,now);
        for(unsigned i=0;i<DPI_MAX_LEGS;++i)dpi_probe_step(&l.probes,i,fds[i+1].revents,now,probe_event,&l);
        if(dpi_migration_step(&l.migrations,now,migration_guard,migration_done,&l)<0)perror("QUIC migration read");
        quic_held_tick(&l,now);udp_tick(&l,now);dpi_quic_forget(&l.quic,now);dpi_pick_expire(&l.picker,now);
        if(l.state_dirty)checkpoint_tick(&l,now,wall_ms());
        dpi_monitor_tick(&l.monitor,now,signal_event,&l);pending(&l,now);round_start(&l,now);
        if(l.bg.hours&&(l.bg.running||now>=l.bg.due||l.bg.resolver>0)){
            bool busy=l.job||active(&l)||dpi_migration_active(&l.migrations);
            for(unsigned j=0;!busy&&j<LIVE_UDP_SAVED;++j)busy=l.udp_saved[j].trial&&l.udp_saved[j].used;
            bg_tick(&l.bg,now,l.monitor.path_epoch,l.interface,l.probe_mark|l.probe_route_mark,busy,fds[4+DPI_MAX_LEGS].revents);
        }
    }
    printf("event=stopped received=%" PRIu64 " modified=%" PRIu64 " generated=%" PRIu64 " send_errors=%" PRIu64 " invalid=%" PRIu64 " overruns=%" PRIu64 "\n",
           l.queue.received,l.modified,l.generated,l.send_errors,l.queue.invalid,l.queue.overruns);
    printf("event=heuristics renewals=%" PRIu64 " signals_suppressed=%" PRIu64 " syn_suppressed=%" PRIu64 "\n",l.renewals,l.signal_suppressed,l.syn_suppressed);
    printf("event=learning-stats predictions=%" PRIu64 " prediction_hits=%" PRIu64 " prediction_misses=%" PRIu64 " prediction_abstained=%" PRIu64
           " predict_rows=%u family_hits=%" PRIu64 " family_rollbacks=%" PRIu64 " entries=%u evictions=%" PRIu64 " flows_refused=%" PRIu64
           " verdicts=%" PRIu64 " sendto=%" PRIu64 "\n",l.picker.stats.predictions,l.picker.stats.prediction_hits,l.picker.stats.prediction_misses,
           l.picker.stats.prediction_abstained,dpi_predict_count(l.picker.predict),l.picker.stats.family_hits,l.picker.stats.family_rollbacks,
           dpi_pick_count(&l.picker),l.picker.evictions,l.monitor.refused,l.queue.verdicts,l.queue.flushes);
    if(watch)printf("event=header-watch received=%" PRIu64 " observed=%" PRIu64 " rejected=%" PRIu64 " overruns=%" PRIu64 "\n",l.watch.received,l.headers_seen,l.headers_rejected,l.watch.overruns);
    if(l.state&&l.state_dirty&&dpi_state_save(l.state,&l.picker,now_ms(),wall_ms()))perror("state save");
    for(unsigned i=0;i<LIVE_HELD;++i)if(l.held[i].count)held_release(&l,&l.held[i],NF_ACCEPT);
    bg_close(&l.bg);
    if(pid_written)unlink(l.pid_file);
    dpi_migration_close(&l.migrations);dpi_nfq_close(&l.watch);dpi_nfq_close(&l.queue);dpi_raw_close(&l.raw);dpi_probes_close(&l.probes);return exit_code;
}
