#ifndef RECHECK_PREDICT_H
#define RECHECK_PREDICT_H
#include "composer.h"
#include "lru.h"
#include <stdbool.h>
#include <stdint.h>
/* Предсказание рабочей модификации до проб. История сопоставима, если совпали
 * путь сети (epoch), протокол, вариант и порт; сравниваются три признака цели:
 * имя (группа сервисов или eTLD+1), подсеть назначения и класс отказа. Строка
 * хранит успехи и пробы одного рецепта (по параметрам, не по ID) или одного
 * семейства модификаций под одним признаком. Ранжирование только советует
 * порядок проб: применение к пользовательскому трафику решает picker. */
enum dpi_feature { DPI_FEATURE_SNI, DPI_FEATURE_PATH, DPI_FEATURE_CLASS, DPI_FEATURES };
#define DPI_PREDICT_ROW_MS UINT64_C(604800000) /* строка живёт неделю после последнего итога */
#define DPI_PREDICT_MIN_EVIDENCE 3u            /* проб в самой опытной из использованных строк */
#define DPI_PREDICT_MIN_SCORE 600u             /* из 1000: меньшая уверенность — воздержаться */
#define DPI_PREDICT_MARGIN 100u                /* отрыв лучшего от второго */
#define DPI_PREDICT_COLLECT_MAX 4u             /* предложений из выученного за один поиск */
struct dpi_predict_key { uint64_t key[DPI_FEATURES]; uint32_t epoch; };
struct dpi_predict_row {
    struct dpi_predict_row *next;
    struct dpi_lru_node lru; /* давность итога: при заданном пределе вытесняется давний */
    struct dpi_recipe recipe; /* count==0 у строки семейства; у строки рецепта — он сам, чтобы предсказание могло предложить выученное вне базового пула */
    uint64_t key, signature, expires_ms;
    uint32_t epoch;
    uint16_t ok, tries;
    uint8_t feature;
};
struct dpi_predictor;
struct dpi_predictor *dpi_predict_new(void);
void dpi_predict_free(struct dpi_predictor *);
unsigned dpi_predict_count(const struct dpi_predictor *);
/* Число строк, вытесненных упором в заданный предел. */
uint64_t dpi_predict_evicted(const struct dpi_predictor *);
/* Необязательный предел числа строк, 0 — без предела (по умолчанию). Строки
 * растут по требованию, а убирает их возраст (неделя без итога). */
void dpi_predict_set_limit(struct dpi_predictor *,uint64_t rows);
uint64_t dpi_predict_limit(const struct dpi_predictor *);
void dpi_predict_record(struct dpi_predictor *,const struct dpi_predict_key *,const struct dpi_recipe *,bool success,uint64_t now);
/* Индекс лучшего кандидата или -1, если доверия нет. */
int dpi_predict_best(const struct dpi_predictor *,const struct dpi_predict_key *,const struct dpi_recipe *candidates,unsigned count,uint64_t now);
/* Уверенные предложения из выученных рецептов (вне пула и в нём), лучшие первыми. */
unsigned dpi_predict_collect(const struct dpi_predictor *,const struct dpi_predict_key *,uint64_t now,struct dpi_recipe *out,unsigned max);
void dpi_predict_expire(struct dpi_predictor *,uint64_t now);
typedef void (*dpi_predict_each_fn)(void *,const struct dpi_predict_row *);
void dpi_predict_each(const struct dpi_predictor *,dpi_predict_each_fn,void *);
bool dpi_predict_restore(struct dpi_predictor *,const struct dpi_predict_row *);
/* Подпись строки семейства: бит 63 отличает её от подписи рецепта. */
uint64_t dpi_predict_group_signature(unsigned group);
#endif
