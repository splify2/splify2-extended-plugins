#ifndef STEER_DPI_PICKER_H
#define STEER_DPI_PICKER_H
#include <stdint.h>
#include <stdbool.h>
#include "composer.h"
#include "predict.h"
#include "lru.h"
/* Таблицы растут по требованию и без предела: записи убирает возраст (срок
 * знания, а у истории без победителя — неделя без использования). Предел числа
 * записей — только настройка (dpi_picker_set_limits, 0 = без предела); при её
 * упоре вытесняется давно не использованное (LRU), счётчик evictions растёт.
 * Наименьший допустимый предел — DPI_LIMIT_MIN: меньший не оставил бы места
 * записям, которые вызывающий держит по указателю. */
#define DPI_CACHE_INITIAL_BUCKETS 16u
#define DPI_FAMILY_INITIAL_BUCKETS 4u
#define DPI_LIMIT_MIN 16u
/* Общий путь сети (подсеть /24 для IPv4, /48 для IPv6): рабочий рецепт одного
 * адреса подсети пробуется первым у соседей уже после одного подтверждения;
 * для имён по eTLD+1 и группам сервисов остаётся кворум DPI_FAMILY_MEMBERS. */
#define DPI_SUBNET_QUORUM 1u
#define DPI_MAX_LEGS 2
#define DPI_FAMILY_MEMBERS 4
#define DPI_TLS_FAMILY_VARIANT 5u
#define DPI_TLS_FAMILY_MS UINT64_C(3600000)
#define DPI_MEDIA_BODY_BYTES 65536u /* supplemental media evidence, not a selection gate */
#define DPI_PROVISIONAL_MS 300000u
#define DPI_LEARNED_MS UINT64_C(604800000) /* seven days of confirmed experience */
#define DPI_TLS_LEARNED_MS UINT64_C(86400000)
#define DPI_UDP_LEARNED_MS UINT64_C(3600000)
struct dpi_target {
    uint8_t family, proto, variant, address[16]; /* variant: 0=TCP, 1=QUICv1, 2=QUICv2, 3=STUN, 4=Discord discovery */
    uint16_t port;
    uint32_t path_epoch; /* interface/provider/VPN change invalidates prior */
    char host[254]; /* exact SNI or Host, no eTLD+1 inheritance */
};
/* Цифры стабильны: часть формата DPI9 и события probe-evidence. */
enum dpi_reason { DPI_R_NONE, DPI_R_HANDSHAKE_ONLY, DPI_R_UNSUITABLE, DPI_R_HTTP_STATUS,
    DPI_R_SHORT_BODY, DPI_R_UNMODIFIED, DPI_R_CERTIFICATE, DPI_R_TIMEOUT, DPI_R_TRANSPORT,
    DPI_R_APPLICATION, DPI_R_DIRECT_BODY, DPI_R_CONFIRMED, DPI_R_CONTROL_UNAVAILABLE,
    DPI_R_TCP_1620, DPI_R_TCP_1620_UNVERIFIED, DPI_R_TCP_1620_CONFIRMED };
bool dpi_target_equal(const struct dpi_target *,const struct dpi_target *);
struct dpi_evidence {
    enum dpi_reason reason;
    uint32_t recipe;
    unsigned status;
    uint64_t bytes, until_ms;
};
struct dpi_cache_entry {
    struct dpi_evidence evidence;
    struct dpi_cache_entry *next, *host_next; /* цепочки корзины и индекса по имени; владеет picker */
    struct dpi_lru_node lru; /* давность использования, для вытеснения при пределе */
    uint64_t last_used_ms; /* RAM: последнее использование по часам picker; 0 — часы не шли */
    uint32_t observation_generation; /* RAM-only correlated UDP progress. */
    struct dpi_target target;
    struct dpi_recipe winner, backup;
    uint64_t expires_ms, cooldown_ms;
    uint64_t learned_until_ms; /* retention; not an active or wildcard lease */
    uint64_t trial_started_ms; /* bounded real-handshake trial; RAM only */
    bool used, confirmed;
    bool rechecking; /* winner stays applied while a warm search re-tests it */
    uint8_t episode_class; /* класс отказа текущего поиска (enum dpi_signal), RAM */
    uint64_t predicted_signature; /* рецепт, поставленный предсказанием первым, RAM */
    bool family_denied; /* семья ошиблась на этом имени: только точный ключ, сохраняется в снимке */
    uint64_t recheck_ms; /* last re-test start, RAM-only */
    uint64_t training_started_ms, training_deadline_ms;
    uint8_t training_rounds;
    uint8_t exhaustions; /* consecutive searches without a winner, RAM-only */
    struct dpi_mod_history history;
};
struct dpi_leg {
    uint32_t id;
    struct dpi_target target;
    struct dpi_recipe recipe;
    uint64_t deadline_ms;
    bool used;
    bool volume; /* bounded HTTPS GET for the TCP 16–20 class */
};
struct dpi_family_prior {
    struct dpi_family_prior *next;
    struct dpi_lru_node lru;
    bool used;
    uint8_t family,proto,variant,members,conflicts; /* conflicts: distinct dissenting confirmations */
    uint16_t port;
    uint32_t epoch;
    uint64_t expires_ms,member_hash[DPI_FAMILY_MEMBERS];
    uint64_t conflict_hash[DPI_FAMILY_MEMBERS+1];
    char suffix[254];
    struct dpi_recipe winner;
};
/* Записи выделяются по одной: указатель, выданный picker, живёт, пока запись
 * не вытеснена или не удалена, и не двигается при росте таблицы. */
/* Счётчики для журнала и тестов; в снимок не пишутся. */
struct dpi_pick_stats { uint64_t family_hits, family_rollbacks, predictions, prediction_hits, prediction_misses, prediction_abstained; };
struct dpi_picker {
    struct dpi_pick_stats stats;
    struct dpi_family_prior **families;
    struct dpi_cache_entry **cache;
    struct dpi_cache_entry **host_heads; /* индекс записей по (имя, порт, путь) */
    uint32_t cache_buckets, family_buckets, host_buckets, cache_count, family_count, sweep, family_sweep;
    struct dpi_lru cache_lru, family_lru;
    uint64_t cache_limit, family_limit; /* 0 — без предела */
    uint64_t evictions; /* записи и семьи, вытесненные только упором в заданный предел */
    struct dpi_predictor *predict;
    uint64_t clock_ms; /* последняя отметка времени от вызывающего: строки предсказателя стареют по ней */
    struct dpi_leg legs[DPI_MAX_LEGS];
    uint32_t next_id;
    uint64_t hash_salt;
    uint64_t family_trial_ms[2]; /* RAM-only aggregate admission rate. */
};
enum dpi_probe_failure { DPI_PROBE_FAILURE_NONE, DPI_PROBE_FAILURE_TIMEOUT, DPI_PROBE_FAILURE_TRANSPORT, DPI_PROBE_FAILURE_CERTIFICATE, DPI_PROBE_FAILURE_APPLICATION };
struct dpi_probe_result {
    bool handshake_only;
    unsigned status;
    bool progress_only; /* CA/valid HTTP body progress, never selection proof. */
    enum dpi_probe_failure failure;
    bool modification_applied; /* actual packet backend ran, not a mere configured candidate */
    bool exchange_ok; /* adapter verified expected protocol/application response */
    bool tls_exchange_ok; /* verified TLS handshake, independent of HTTP */
    bool certificate_ok;
    bool reply_correlated; /* typed UDP transaction, never a certificate claim */
    bool body_complete; /* message framing finished, regardless of HTTP status */
    bool volume_ok; /* verified 2xx body exceeded the TCP 16–20 threshold */
    bool volume_stalled; /* timeout with a partial 2xx body and no recent progress */
    uint64_t handshake_ms; /* verified before the probe deadline, even if HTTP later times out */
    uint64_t unique_bytes; /* decrypted application bytes, not packet counters */
};
static inline bool dpi_probe_http_complete(const struct dpi_probe_result *r) {
    return r->certificate_ok&&r->exchange_ok&&r->body_complete&&!r->failure&&r->status>=200&&r->status<=599;
}
/* CA + verified handshake, without a body-success claim. */
bool dpi_pick_tls_learn(struct dpi_picker *,const struct dpi_target *,const struct dpi_recipe *,const struct dpi_probe_result *,uint64_t);
const struct dpi_recipe *dpi_pick_family_candidate(const struct dpi_picker *,const struct dpi_target *,uint64_t);
/* Caller checks real-client capabilities and global two-trial budget first. */
const struct dpi_recipe *dpi_pick_family_trial(struct dpi_picker *,const struct dpi_target *,uint64_t);
/* Предсказание рабочего (R-161): класс отказа записывается в запись цели,
 * dpi_pick_predict ставит самого вероятного кандидата первым, если сопоставимая
 * история достаточна (docs/22-learning-prediction.md); иначе порядок остаётся.
 * Итоги проб (dpi_pick_record_context) пополняют историю сами. */
void dpi_pick_note_class(struct dpi_picker *,const struct dpi_target *,unsigned failure_class);
bool dpi_pick_predict(struct dpi_picker *,const struct dpi_target *,struct dpi_recipe *candidates,unsigned count,uint64_t now_ms);
/* Уверенные выученные рецепты для этой цели (в том числе вне базового пула). */
unsigned dpi_pick_propose(struct dpi_picker *,const struct dpi_target *,struct dpi_recipe *out,unsigned max,uint64_t now_ms);
void dpi_pick_predict_each(const struct dpi_picker *,dpi_predict_each_fn,void *);
bool dpi_pick_predict_restore(struct dpi_picker *,const struct dpi_predict_row *);
/* Ключ семейства допустим для снимка: eTLD+1, @группа сервисов или #путь сети. */
bool dpi_family_key_valid(const char *key);
void dpi_picker_init(struct dpi_picker *p);
/* Необязательные пределы числа записей кэша, семей и строк предсказателя; 0 —
 * без предела (по умолчанию). Ненулевой предел меньше DPI_LIMIT_MIN отвергается
 * (false), ничего не меняя. Уменьшение предела вытесняет лишнее сразу. */
bool dpi_picker_set_limits(struct dpi_picker *p,uint64_t cache,uint64_t family,uint64_t predict);
void dpi_picker_free(struct dpi_picker *p);
/* free + init: безопасно и для обнулённого picker, и для уже заполненного;
 * заданные пределы сохраняются. */
void dpi_picker_reset(struct dpi_picker *p);
/* Обход записей для снимка и тестов; порядок не определён. */
unsigned dpi_pick_count(const struct dpi_picker *);
unsigned dpi_pick_family_count(const struct dpi_picker *);
typedef void (*dpi_pick_each_fn)(void *,const struct dpi_cache_entry *);
typedef void (*dpi_pick_family_each_fn)(void *,const struct dpi_family_prior *);
void dpi_pick_each(const struct dpi_picker *,dpi_pick_each_fn,void *);
void dpi_pick_family_each(const struct dpi_picker *,dpi_pick_family_each_fn,void *);
/* Запись цели, созданная при необходимости; для разбора состояния и тестов. */
struct dpi_cache_entry *dpi_pick_slot(struct dpi_picker *,const struct dpi_target *);
/* Restore a validated record into its four-way bucket, preserving the bound. */
void dpi_pick_restore(struct dpi_picker *,const struct dpi_cache_entry *);
bool dpi_pick_family_restore(struct dpi_picker *,const struct dpi_family_prior *);
/* Snapshot-only compression of consistent CA/body-confirmed family members.
 * Hot exact leases stay in RAM; exceptions and active trials remain exact. */
bool dpi_pick_folded(const struct dpi_picker *,const struct dpi_cache_entry *,uint64_t now_ms);
#define DPI_DISCOVERY_QUORUM 3u
/* Recognized discovery class only; always a new real-request trial, not lease. */
const struct dpi_recipe *dpi_pick_discovery_prior(const struct dpi_picker *,const struct dpi_target *,uint64_t);
void dpi_pick_discovery_learn(struct dpi_picker *,const struct dpi_target *,const struct dpi_recipe *,uint64_t);
void dpi_pick_discovery_failed(struct dpi_picker *,const struct dpi_target *,const struct dpi_recipe *,uint64_t);
/* Exact stale experience, requiring a new correlated/verified exchange. */
const struct dpi_recipe *dpi_pick_exact_prior(const struct dpi_picker *,const struct dpi_target *,uint64_t now_ms);
/* One expired exact TCP candidate trial per 10 s. Caller bounds concurrent
 * trials and proves actual application / correlated server progress. */
const struct dpi_recipe *dpi_pick_trial_candidate(const struct dpi_picker *,const struct dpi_target *,uint64_t now_ms);
const struct dpi_recipe *dpi_pick_trial(struct dpi_picker *,const struct dpi_target *,uint64_t now_ms);
/* Lower-confidence, correlated progress on the original UDP flow. No body/
 * certificate claim, no family aggregation, short-lived exact decision. */
void dpi_pick_observed(struct dpi_picker *,const struct dpi_target *,const struct dpi_recipe *,uint64_t now_ms);
/* Warm <=700ms from start of symptom, cold <=10s. Return legs, cache hit=0
 * (unless rechecking), busy/cooldown/no time=-1. */
/* Keep the winner applied but let a search for this target begin. At most
 * one episode per DPI_RECHECK_MS per target; false when rate-limited. */
#define DPI_RECHECK_MS 10000u
bool dpi_pick_recheck(struct dpi_picker *,const struct dpi_target *,uint64_t now_ms);
/* Search ended without a winner: drop a rechecked winner and back off
 * 60 s doubling per consecutive exhaustion, capped at 32 min. */
void dpi_pick_exhausted(struct dpi_picker *,const struct dpi_target *,uint64_t now_ms);
/* A user flow carrying this exact winner received server payload: slide a
 * provisional expiry forward. Returns true when an entry was renewed. */
bool dpi_pick_renew(struct dpi_picker *,const struct dpi_target *,uint32_t recipe_id,uint64_t now_ms);
/* Warm <=700ms may escalate to cold <=10s within one episode. */
int dpi_pick_begin(struct dpi_picker *p, const struct dpi_target *target, bool cold,
                   uint64_t started_ms, uint64_t now_ms, const struct dpi_recipe *recipes,
                   unsigned count, struct dpi_leg out[DPI_MAX_LEGS]);
/* 1 = provisional switch, 0 = failed/expired/no proof. */
int dpi_pick_result(struct dpi_picker *p, uint32_t id, const struct dpi_probe_result *result, uint64_t now_ms);
/* Deferred proof upgrades provisional winner. Needs >=64KiB and valid body. */
int dpi_pick_confirm(struct dpi_picker *p, const struct dpi_target *target,
                     uint32_t recipe_id, const struct dpi_probe_result *result, uint64_t now_ms);
const struct dpi_cache_entry *dpi_pick_cached(struct dpi_picker *p, const struct dpi_target *target, uint64_t now_ms);
/* Prior only: same exact hostname/port/path, new address still gets its own probe. */
const struct dpi_recipe *dpi_pick_host_prior(const struct dpi_picker *,const struct dpi_target *,uint64_t);
void dpi_pick_invalidate(struct dpi_picker *p, const struct dpi_target *target, uint64_t now_ms);
bool dpi_pick_cooling(const struct dpi_picker *p, const struct dpi_target *target, uint64_t now_ms);
void dpi_pick_pause(struct dpi_picker *p, const struct dpi_target *target, uint64_t now_ms);
void dpi_pick_record(struct dpi_picker *p, const struct dpi_target *target, const struct dpi_recipe *recipe, bool success, bool applied);
void dpi_pick_record_context(struct dpi_picker *,const struct dpi_target *,const struct dpi_recipe *,bool success,bool applied,uint8_t stage,uint8_t capabilities);
const struct dpi_mod_history *dpi_pick_history(const struct dpi_picker *p, const struct dpi_target *target);
void dpi_pick_expire(struct dpi_picker *p, uint64_t now_ms);

#endif
