#ifndef RECHECK_LRU_H
#define RECHECK_LRU_H
#include <stddef.h>
/* Список по давности использования: голова — недавно использованное, хвост —
 * то, что вытесняется первым при заданном пределе. Узел встроен в запись;
 * вставка, снятие и перенос в голову — O(1), память на запись — два указателя. */
struct dpi_lru_node { struct dpi_lru_node *prev, *next; };
struct dpi_lru { struct dpi_lru_node *head, *tail; };
static inline void dpi_lru_unlink(struct dpi_lru *l, struct dpi_lru_node *n) {
    if (n->prev) n->prev->next = n->next; else if (l->head == n) l->head = n->next; else return; /* не в списке */
    if (n->next) n->next->prev = n->prev; else l->tail = n->prev;
    n->prev = n->next = NULL;
}
static inline void dpi_lru_front(struct dpi_lru *l, struct dpi_lru_node *n) {
    if (l->head == n) return;
    dpi_lru_unlink(l, n);
    n->next = l->head; n->prev = NULL;
    if (l->head) l->head->prev = n; else l->tail = n;
    l->head = n;
}
#endif
