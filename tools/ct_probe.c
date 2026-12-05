#define _GNU_SOURCE
#include "migration.h"
#include <errno.h>
#include <arpa/inet.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netlink.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
static uint64_t ms(void) {
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (uint64_t)t.tv_sec * 1000 + (unsigned)t.tv_nsec / 1000000;
}
struct result {
    bool done, success, cancel;
    unsigned guards;
    uint16_t port;
};
static bool guard(void *ctx, uint64_t tag) {
    (void)tag;
    struct result *r = ctx;
    return !r->cancel || ++r->guards < 2;
}
static void completed(void *ctx, uint64_t tag, bool success, uint16_t port) {
    (void)tag;
    struct result *r = ctx;
    r->done = true;
    r->success = success;
    r->port = port;
}
static int lookup(const struct dpi_ct_snapshot *requested, struct dpi_ct_snapshot *result) {
    struct dpi_migrations m;
    if (dpi_migration_open(&m))
        return -1;
    struct dpi_ct_message message;
    if (dpi_ct_query(requested, false, 1000, &message)) {
        dpi_migration_close(&m);
        return -1;
    }
    struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
    if (sendto(m.fd, message.bytes, message.length, 0, (struct sockaddr *)&kernel,
               sizeof(kernel)) != (ssize_t)message.length) {
        dpi_migration_close(&m);
        return -1;
    }
    uint64_t deadline = ms() + 200;
    bool found = false, acked = false;
    while (ms() < deadline && (!found || !acked)) {
        struct pollfd fd = {.fd = m.fd, .events = POLLIN};
        if (poll(&fd, 1, 20) < 0)
            break;
        ssize_t n = recv(m.fd, m.buffer, sizeof(m.buffer), MSG_DONTWAIT);
        if (n < 0)
            continue;
        size_t off = 0;
        while ((size_t)n - off >= sizeof(struct nlmsghdr)) {
            const struct nlmsghdr *h = (const struct nlmsghdr *)(m.buffer + off);
            if (h->nlmsg_len < sizeof(*h) || h->nlmsg_len > (size_t)n - off)
                break;
            if (h->nlmsg_seq == 1000) {
                if (h->nlmsg_type == NLMSG_ERROR) {
                    if (h->nlmsg_len < NLMSG_LENGTH(sizeof(struct nlmsgerr)) ||
                        ((const struct nlmsgerr *)NLMSG_DATA(h))->error) {
                        dpi_migration_close(&m);
                        return -1;
                    }
                    acked = true;
                } else {
                    uint32_t seq;
                    if (dpi_ct_decode(h, h->nlmsg_len, &seq, result) == 1)
                        found = true;
                }
            }
            size_t step = NLMSG_ALIGN(h->nlmsg_len);
            if (step > (size_t)n - off)
                break;
            off += step;
        }
    }
    dpi_migration_close(&m);
    return found && acked ? 0 : -1;
}
int main(int argc, char **argv) {
    if (argc != 7 && argc != 8) {
        fprintf(stderr, "usage: recheck-ct-probe CLIENT-IP CLIENT-PORT SERVER-IP SERVER-PORT "
                        "EXTERNAL-IP EXTERNAL-PORT [stale|cancel]\n");
        return 2;
    }
    struct dpi_ct_snapshot s = {.complete = true, .id = 1};
    s.original.family = s.reply.family = strchr(argv[1], ':') ? 6 : 4;
    s.original.proto = s.reply.proto = 17;
    int af = s.original.family == 4 ? AF_INET : AF_INET6;
    if (inet_pton(af, argv[1], s.original.source) != 1 ||
        inet_pton(af, argv[3], s.original.destination) != 1 ||
        inet_pton(af, argv[5], s.reply.destination) != 1)
        return 2;
    s.original.sport = (uint16_t)atoi(argv[2]);
    s.original.dport = s.reply.sport = (uint16_t)atoi(argv[4]);
    s.reply.dport = (uint16_t)atoi(argv[6]);
    memcpy(s.reply.source, s.original.destination, 16);
    struct dpi_ct_snapshot actual;
    if (lookup(&s, &actual)) {
        fprintf(stderr, "lookup failed\n");
        return 1;
    }
    struct result result = {.cancel = argc == 8 && !strcmp(argv[7], "cancel")};
    if (argc == 8 && !strcmp(argv[7], "stale"))
        actual.id ^= 1;
    struct dpi_migrations migrations;
    if (dpi_migration_open(&migrations))
        return 1;
    uint64_t started = ms();
    if (dpi_migration_start(&migrations, &actual, 1, started) < 0) {
        fprintf(stderr,"migration start refused errno=%d status=%#x complex=%d\n",errno,actual.status,actual.complex);
        dpi_migration_close(&migrations);
        return 1;
    }
    while (!result.done && ms() - started < 500) {
        struct pollfd fd = {.fd = migrations.fd, .events = POLLIN};
        if (poll(&fd, 1, 20) < 0)
            break;
        if (dpi_migration_step(&migrations, ms(), guard, completed, &result))
            break;
    }
    printf("{\"done\":%s,\"migrated\":%s,\"port\":%u,\"restored\":%llu,\"elapsed_ms\":%llu}\n",
           result.done ? "true" : "false", result.success ? "true" : "false", result.port,
           (unsigned long long)migrations.restored, (unsigned long long)(ms() - started));
    dpi_migration_close(&migrations);
    return result.done && (result.success || argc == 8) ? 0 : 1;
}
