#ifndef STEER_DPI_COMPOSER_H
#define STEER_DPI_COMPOSER_H
#include <stdint.h>
#include <stdbool.h>
#define DPI_MAX_MODS 3
/* Базовый пул — десять рецептов; вместимость шире, чтобы выученные рецепты
 * (предсказание, взаимодействия) добавлялись к пулу, а не вытесняли его. */
#define DPI_POOL_SIZE 10
#define DPI_MAX_CANDIDATES 16
enum dpi_mod_kind { DPI_MOD_SPLIT, DPI_MOD_DISORDER, DPI_MOD_FAKE_TLS,
                    DPI_MOD_HOSTFAKE, DPI_MOD_FAKE_QUIC, DPI_MOD_IPFRAG,
                    DPI_MOD_QUIC_SPLIT, DPI_MOD_QUIC_DISORDER, DPI_MOD_FAKE_STUN, DPI_MOD_KINDS };
enum dpi_fooling { DPI_FOOL_NONE=0, DPI_FOOL_MD5=1, DPI_FOOL_BADSEQ=2,
                   DPI_FOOL_BADSUM=4, DPI_FOOL_TS=8, DPI_FOOL_TTL4=16, DPI_FOOL_TTL6=32, DPI_FOOL_TTL8=64 };
/* Коды параметра зависят от kind. Они входят в сигнатуру и снимок состояния:
 * уже назначенный код нельзя переиспользовать для других маркеров/байтов. */
enum dpi_tcp_shape {
    DPI_POS_MIDSLD=0, DPI_POS_SNIEXT=1, DPI_POS_STUN_1=2,
    DPI_POS_SNIEXT_OV1=3, DPI_POS_GOOGLE_1=4, DPI_POS_ENDHOST=5, DPI_POS_GOOGLE_2=6,
    DPI_HOST_GOOGLE_TS=2
};
enum dpi_udp_shape {
    DPI_UDP_FRESH=0, /* Google QUIC: запечатать заново с новым CID; STUN: новый TID */
    DPI_UDP_RAW_DEFAULT620=1, DPI_UDP_RAW_DBANK=2, DPI_UDP_RAW_STUN=3
};
#define DPI_RECIPE_POSITION_MAX 6
#define DPI_RECIPE_REPEATS_MAX 6
enum dpi_step2_recipe {
    DPI_YV08=18, DPI_YV_SNIEXT_OV1=19, DPI_YV_GOOGLE_681=20, DPI_YV_ENDHOST=21,
    DPI_DISCORD_GOOGLE_652=22, DPI_YV_DEFAULT620=107, DPI_DISCORD_STUN6=206, DPI_DISCORD_DBANK6=207
};
struct dpi_modification {
    enum dpi_mod_kind kind;
    uint16_t repeats;
    uint8_t fooling;
    uint8_t position; /* split/disorder: dpi_tcp_shape; fake TLS: 0=копия, 1=IANA;
                       * hostfake: 0=example.org, 1=ozon.ru, 2=google.com/TS; UDP: dpi_udp_shape */
    uint16_t overlap; /* 0..1024 stale bytes, trimmed by receiver TCP */
};
struct dpi_recipe {
    uint32_t id;
    uint8_t count;
    struct dpi_modification mods[DPI_MAX_MODS];
};
/* Only outcomes of isolated modification trials belong here. Combination wins
 * do not establish that each component worked. Scores are a caller-owned prior. */
/* Семейство модификаций — общий механизм воздействия на DPI. Проверка идёт по
 * представителю семейства, результат хранится на уровне семейства, а остальные
 * члены остаются в пуле: если представитель не прошёл, перебор внутри семейства
 * продолжается после представителей других семейств. */
enum dpi_group { DPI_GROUP_NONE, DPI_GROUP_SPLIT, DPI_GROUP_DISORDER, DPI_GROUP_FAKE, DPI_GROUP_HOSTFAKE,
                 DPI_GROUP_FAKE_SPLIT, DPI_GROUP_FAKE_DISORDER, DPI_GROUP_FAKE_HOSTFAKE, DPI_GROUP_IPFRAG,
                 DPI_GROUP_QUIC_FAKE, DPI_GROUP_QUIC_SPLIT, DPI_GROUP_QUIC_DISORDER, DPI_GROUP_QUIC_COMBO,
                 DPI_GROUP_STUN, DPI_GROUP_STUN_QUIC, DPI_GROUPS };
unsigned dpi_recipe_group(const struct dpi_recipe *);
#define DPI_OUTCOMES 8
enum dpi_trial_stage { DPI_STAGE_HANDSHAKE=1, DPI_STAGE_BODY=2, DPI_STAGE_UDP=3 };
struct dpi_outcome { uint64_t signature;uint16_t successes,trials;uint8_t stage,capabilities; };
struct dpi_mod_history {
    uint16_t successes[DPI_MOD_KINDS], trials[DPI_MOD_KINDS]; /* legacy diagnostics, not priors */
    struct dpi_outcome outcomes[DPI_OUTCOMES];
    /* Итоги по семействам и стадиям (индекс стадии 1..3), любые рецепты семейства. */
    uint16_t group_ok[DPI_STAGE_UDP+1][DPI_GROUPS], group_tries[DPI_STAGE_UDP+1][DPI_GROUPS];
};
/* Оценка семейства 0..1000 на стадии без конкретного опыта: 500. */
unsigned dpi_group_score(const struct dpi_mod_history *,unsigned stage,unsigned group);
uint64_t dpi_recipe_signature(const struct dpi_recipe *);
void dpi_history_record(struct dpi_mod_history *,const struct dpi_recipe *,uint8_t stage,uint8_t capabilities,bool success);
void dpi_compose_rank(const struct dpi_mod_history *,uint8_t stage,uint8_t capabilities,struct dpi_recipe *,unsigned count);
/* Same order for every host. Protocol is a capability filter, not a service preset.
 * A proven modification can move to the front; remaining order is stable. */
unsigned dpi_compose(uint8_t proto, const struct dpi_mod_history *history,
                     struct dpi_recipe out[DPI_MAX_CANDIDATES]);
unsigned dpi_compose_udp(uint8_t variant,const struct dpi_mod_history *,struct dpi_recipe out[DPI_MAX_CANDIDATES]);
struct dpi_target;
unsigned dpi_compose_target(const struct dpi_target *,const struct dpi_mod_history *,uint8_t stage,uint8_t caps,
                            struct dpi_recipe out[DPI_MAX_CANDIDATES]);
bool dpi_recipe_target_allowed(const struct dpi_recipe *,const struct dpi_target *);
bool dpi_recipe_extended(const struct dpi_recipe *);
bool dpi_target_googlevideo(const struct dpi_target *);
bool dpi_discord_udp_port(uint16_t port,bool dbank);
/* Episode-local failed recipe IDs (bits 1..4), after applied transport trials.
 * Replace only unstarted candidates; retain IDs of existing persisted recipes.
 * A failed parent does not rule out a useful interaction with another parent. */
unsigned dpi_compose_refine(uint16_t failed_ids, struct dpi_recipe *remaining,
                            unsigned count);
/* Applied isolated fake failures open another rejection mechanism. The full
 * episode pool includes launched candidates, so exact parameters are not
 * repeated. Only indices >= next may be replaced; total bound stays ten. */
unsigned dpi_compose_fooling(uint16_t failed_shapes,uint8_t failed_fooling,
                            struct dpi_recipe *pool,unsigned count,unsigned next);
int dpi_recipe_parse(const char *text, struct dpi_recipe *out);
bool dpi_recipe_valid(const struct dpi_recipe *recipe, uint8_t proto);
#endif
