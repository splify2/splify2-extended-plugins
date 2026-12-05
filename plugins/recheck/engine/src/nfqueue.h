#ifndef STEER_DPI_NFQUEUE_H
#define STEER_DPI_NFQUEUE_H
#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>
#include "ctwire.h"
#define DPI_NFQ_BUFFER 73728u
#define DPI_NFQ_BATCH 64u /* пакетов за один проход чтения и один sendto вердиктов */
struct dpi_nfq_packet {
    uint32_t id, mark, skb_info, captured_length;
    uint64_t flow_id;
    struct dpi_ct_snapshot ct;
    bool has_id, tracked, reply;
    bool original_tuple;
    uint8_t original_family, original_source[16];
    uint16_t original_sport;
    const uint8_t *payload;
    size_t length;
};
/* Вердикты за один проход чтения копятся в буфере и уходят одним sendto:
 * без обнуления 4 КБ и без системного вызова на каждый пакет. */
struct dpi_nfqueue {
    int fd; uint16_t number; uint32_t seq; uint64_t received, invalid, overruns;
    uint8_t *out; size_t out_length, out_capacity; bool batching;
    uint64_t verdicts, flushes; /* вердиктов и sendto: отношение — размер пачки */
};
typedef int (*dpi_nfq_fn)(void *, const struct dpi_nfq_packet *); /* returns NF_ACCEPT/NF_DROP/DPI_NFQ_DEFER */
#define DPI_NFQ_DEFER (-2)
/* Accept a replacement L3 datagram while retaining its conntrack/NAT object. */
int dpi_nfq_replace(struct dpi_nfqueue *,uint32_t id,const uint8_t *,size_t);
int dpi_nfq_verdict(struct dpi_nfqueue *,uint32_t id,unsigned verdict);
/* Отправить накопленные вердикты сейчас: перед внешним действием, которое не должно их обгонять. */
int dpi_nfq_flush(struct dpi_nfqueue *);
/* Linux UAPI only; full packet, conntrack metadata. Очередь по умолчанию
 * DPI_NFQ_QUEUE_LEN пакетов. fail_open (NFQA_CFG_F_FAIL_OPEN) — по умолчанию
 * у живого процесса: при переполнении очереди пакет проходит без обработки, а
 * не теряется; строгий режим (--strict) оставляет потерю, которую восполнит
 * повтор отправителя. Отдельно от этого флага правило nftables `queue ... bypass`
 * (его выписывает steer) пропускает трафик, пока процесса нет совсем. */
#define DPI_NFQ_QUEUE_LEN 4096u
int dpi_nfq_open(struct dpi_nfqueue *q, uint16_t number);
int dpi_nfq_open_range(struct dpi_nfqueue *,uint16_t number,uint32_t copy_range);
int dpi_nfq_open_ex(struct dpi_nfqueue *,uint16_t number,uint32_t copy_range,uint32_t queue_length,bool fail_open);
void dpi_nfq_close(struct dpi_nfqueue *q);
int dpi_nfq_read(struct dpi_nfqueue *q, void *buffer, size_t size, dpi_nfq_fn fn, void *context);
/* Pure decoder for tests; input is one complete netlink message. */
int dpi_nfq_decode(const void *message, size_t length, struct dpi_nfq_packet *packet);
#endif
