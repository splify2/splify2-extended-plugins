#define _GNU_SOURCE
#include "migration.h"
#include <arpa/inet.h>
#include <errno.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_conntrack.h>
#include <linux/netlink.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
static bool same_tuple(const struct dpi_ct_tuple *a, const struct dpi_ct_tuple *b) {
    return a->family == b->family && a->proto == b->proto && a->sport == b->sport &&
           a->dport == b->dport && !memcmp(a->source, b->source, 16) &&
           !memcmp(a->destination, b->destination, 16);
}
static bool matches(const struct dpi_ct_snapshot *a, const struct dpi_ct_snapshot *b) {
    return a->id == b->id && a->zone == b->zone && same_tuple(&a->original, &b->original) &&
           same_tuple(&a->reply, &b->reply);
}
static int reserve(const struct dpi_ct_snapshot *s, uint16_t *port) {
    int family = s->original.family == 4 ? AF_INET : AF_INET6;
    for (unsigned attempt = 0; attempt < 4; ++attempt) {
        int fd = socket(family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 0)
            return -1;
        struct sockaddr_storage storage = {0};
        socklen_t length;
        if (family == AF_INET) {
            struct sockaddr_in *a = (struct sockaddr_in *)&storage;
            a->sin_family = AF_INET;
            memcpy(&a->sin_addr, s->reply.destination, 4);
            length = sizeof(*a);
        } else {
            struct sockaddr_in6 *a = (struct sockaddr_in6 *)&storage;
            a->sin6_family = AF_INET6;
            memcpy(&a->sin6_addr, s->reply.destination, 16);
            length = sizeof(*a);
        }
        if (bind(fd, (struct sockaddr *)&storage, length) ||
            getsockname(fd, (struct sockaddr *)&storage, &length)) {
            int error = errno;
            close(fd);
            errno = error;
            return -1;
        }
        uint16_t selected = ntohs(family == AF_INET ? ((struct sockaddr_in *)&storage)->sin_port
                                                    : ((struct sockaddr_in6 *)&storage)->sin6_port);
        if (selected && selected != s->reply.dport) {
            *port = selected;
            return fd;
        }
        close(fd);
    }
    errno = EADDRINUSE;
    return -1;
}
int dpi_migration_open(struct dpi_migrations *m) {
    memset(m, 0, sizeof(*m));
    m->fd = -1;
    for (unsigned i = 0; i < DPI_MIGRATION_JOBS; ++i)
        m->jobs[i].reservation = -1;
    int fd = socket(AF_NETLINK, SOCK_RAW | SOCK_NONBLOCK | SOCK_CLOEXEC, NETLINK_NETFILTER);
    if (fd < 0)
        return -1;
    struct sockaddr_nl local = {.nl_family = AF_NETLINK};
    int receive = 16384;
    if (bind(fd, (struct sockaddr *)&local, sizeof(local)) ||
        setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &receive, sizeof(receive))) {
        int error = errno;
        close(fd);
        errno = error;
        return -1;
    }
    m->fd = fd;
    return 0;
}
void dpi_migration_close(struct dpi_migrations *m) {
    for (unsigned i = 0; i < DPI_MIGRATION_JOBS; ++i) {
        if (m->jobs[i].reservation >= 0)
            close(m->jobs[i].reservation);
        m->jobs[i].reservation = -1;
        m->jobs[i].stage = DPI_MIGRATION_UNUSED;
    }
    if (m->fd >= 0)
        close(m->fd);
    m->fd = -1;
}
bool dpi_migration_active(const struct dpi_migrations *m) {
    for (unsigned i = 0; i < DPI_MIGRATION_JOBS; ++i)
        if (m->jobs[i].stage != DPI_MIGRATION_UNUSED)
            return true;
    return false;
}
static int send_stage(struct dpi_migrations *m, struct dpi_migration_job *j,
                      enum dpi_migration_stage stage) {
    if (!++m->sequence)
        ++m->sequence;
    j->sequence = m->sequence;
    j->stage = stage;
    j->acked = false;
    j->queried = false;
    struct dpi_ct_message message;
    int built;
    if (stage == DPI_MIGRATION_QUERY)
        built = dpi_ct_query(&j->expected, false, j->sequence, &message);
    else if (stage == DPI_MIGRATION_REMOVE)
        built = dpi_ct_query(&j->current, true, j->sequence, &message);
    else
        built = dpi_ct_create(&j->current,
                              stage == DPI_MIGRATION_CREATE ? j->port : j->current.reply.dport,
                              j->sequence, &message);
    if (built)
        return -1;
    struct sockaddr_nl kernel = {.nl_family = AF_NETLINK};
    ssize_t bytes = sendto(m->fd, message.bytes, message.length, MSG_DONTWAIT,
                           (struct sockaddr *)&kernel, sizeof(kernel));
    return bytes == (ssize_t)message.length ? 0 : -1;
}
int dpi_migration_start(struct dpi_migrations *m, const struct dpi_ct_snapshot *snapshot,
                        uint64_t tag, uint64_t now) {
    if (m->fd < 0 || !dpi_ct_source_nat_only(snapshot)) {
        errno = EINVAL;
        return -1;
    }
    struct dpi_migration_job *j = NULL;
    for (unsigned i = 0; i < DPI_MIGRATION_JOBS; ++i) {
        struct dpi_migration_job *s = &m->jobs[i];
        if (s->stage != DPI_MIGRATION_UNUSED && s->tag == tag) {
            errno = EALREADY;
            return -1;
        }
        if (s->stage == DPI_MIGRATION_UNUSED)
            j = s;
    }
    if (!j) {
        errno = EBUSY;
        return -1;
    }
    uint16_t port;
    int reservation = reserve(snapshot, &port);
    if (reservation < 0)
        return -1;
    memset(j, 0, sizeof(*j));
    j->expected = *snapshot;
    j->tag = tag;
    j->port = port;
    j->reservation = reservation;
    j->deadline = now + 200;
    if (send_stage(m, j, DPI_MIGRATION_QUERY)) {
        int error = errno;
        close(reservation);
        j->reservation = -1;
        j->stage = DPI_MIGRATION_UNUSED;
        errno = error;
        return -1;
    }
    return (int)(j - m->jobs);
}
static void finish(struct dpi_migrations *m, struct dpi_migration_job *j, bool success,
                   dpi_migration_done done, void *ctx) {
    uint64_t tag = j->tag;
    uint16_t port = j->port;
    if (j->reservation >= 0)
        close(j->reservation);
    j->reservation = -1;
    j->stage = DPI_MIGRATION_UNUSED;
    if (success)
        ++m->completed;
    else
        ++m->failed;
    if (done)
        done(ctx, tag, success, port);
}
static void failure(struct dpi_migrations *m, struct dpi_migration_job *j, uint64_t now,
                    dpi_migration_done done, void *ctx) {
    if (j->deleted && j->stage != DPI_MIGRATION_RESTORE) {
        j->deadline = now + 100;
        if (!send_stage(m, j, DPI_MIGRATION_RESTORE))
            return;
    }
    finish(m, j, false, done, ctx);
}
static void advance(struct dpi_migrations *m, struct dpi_migration_job *j, uint64_t now,
                    dpi_migration_guard guard, dpi_migration_done done, void *ctx) {
    if (j->stage == DPI_MIGRATION_QUERY) {
        if (!j->acked || !j->queried)
            return;
        if (!dpi_ct_source_nat_only(&j->current) || !matches(&j->expected, &j->current) ||
            (j->current.counters && j->current.reply_bytes > 8192) ||
            (guard && !guard(ctx, j->tag))) {
            failure(m, j, now, done, ctx);
            return;
        }
        if (send_stage(m, j, DPI_MIGRATION_REMOVE))
            failure(m, j, now, done, ctx);
    } else if (j->stage == DPI_MIGRATION_REMOVE) {
        j->deleted = true;
        if ((guard && !guard(ctx, j->tag)) || send_stage(m, j, DPI_MIGRATION_CREATE))
            failure(m, j, now, done, ctx);
    } else if (j->stage == DPI_MIGRATION_CREATE)
        finish(m, j, true, done, ctx);
    else if (j->stage == DPI_MIGRATION_RESTORE) {
        ++m->restored;
        finish(m, j, false, done, ctx);
    }
}
int dpi_migration_step(struct dpi_migrations *m, uint64_t now, dpi_migration_guard guard,
                       dpi_migration_done done, void *ctx) {
    if (m->fd < 0)
        return 0;
    for (unsigned batch = 0; batch < 4; ++batch) {
        struct sockaddr_nl peer = {0};
        struct iovec iov = {.iov_base = m->buffer, .iov_len = sizeof(m->buffer)};
        struct msghdr msg = {
            .msg_name = &peer, .msg_namelen = sizeof(peer), .msg_iov = &iov, .msg_iovlen = 1};
        ssize_t bytes = recvmsg(m->fd, &msg, MSG_DONTWAIT);
        if (bytes < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK)
                break;
            if (errno == EINTR)
                continue;
            if(errno==ENOBUFS)break; /* absolute deadlines handle lost ACKs */
            return -1;
        }
        if (peer.nl_pid || msg.msg_flags & MSG_TRUNC)
            continue;
        size_t offset = 0;
        while ((size_t)bytes - offset >= sizeof(struct nlmsghdr)) {
            const struct nlmsghdr *h = (const struct nlmsghdr *)(m->buffer + offset);
            if (h->nlmsg_len < sizeof(*h) || h->nlmsg_len > (size_t)bytes - offset)
                break;
            struct dpi_migration_job *j = NULL;
            for (unsigned i = 0; i < DPI_MIGRATION_JOBS; ++i)
                if (m->jobs[i].stage != DPI_MIGRATION_UNUSED && m->jobs[i].sequence == h->nlmsg_seq)
                    j = &m->jobs[i];
            if (j) {
                if (h->nlmsg_type == NLMSG_ERROR) {
                    if (h->nlmsg_len < NLMSG_LENGTH(sizeof(struct nlmsgerr)))
                        failure(m, j, now, done, ctx);
                    else {
                        const struct nlmsgerr *error = NLMSG_DATA(h);
                        if (error->error)
                            failure(m, j, now, done, ctx);
                        else {
                            j->acked = true;
                            advance(m, j, now, guard, done, ctx);
                        }
                    }
                } else if (j->stage == DPI_MIGRATION_QUERY) {
                    uint32_t sequence;
                    if (dpi_ct_decode(h, h->nlmsg_len, &sequence, &j->current) != 1)
                        failure(m, j, now, done, ctx);
                    else {
                        j->queried = true;
                        advance(m, j, now, guard, done, ctx);
                    }
                }
            }
            size_t step = NLMSG_ALIGN(h->nlmsg_len);
            if (step > (size_t)bytes - offset)
                break;
            offset += step;
        }
    }
    for (unsigned i = 0; i < DPI_MIGRATION_JOBS; ++i) {
        struct dpi_migration_job *j = &m->jobs[i];
        if (j->stage != DPI_MIGRATION_UNUSED && now >= j->deadline)
            failure(m, j, now, done, ctx);
    }
    return 0;
}
