#include "ctwire.h"
#include <arpa/inet.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_conntrack.h>
#include <linux/netlink.h>
#include <string.h>
static int attrs(const uint8_t *b, size_t n, const struct nlattr **out, unsigned max) {
    memset(out, 0, (max + 1) * sizeof(*out));
    while (n) {
        if (n < sizeof(struct nlattr))
            return -1;
        const struct nlattr *a = (const struct nlattr *)b;
        if (a->nla_len < sizeof(*a) || a->nla_len > n)
            return -1;
        unsigned type = a->nla_type & NLA_TYPE_MASK;
        if (type <= max) {
            if (out[type])
                return -1;
            out[type] = a;
        }
        size_t step = NLA_ALIGN(a->nla_len);
        if (step > n)
            return a->nla_len == n ? 0 : -1;
        b += step;
        n -= step;
    }
    return 0;
}
static const uint8_t *data(const struct nlattr *a) { return (const uint8_t *)a + sizeof(*a); }
static bool bytes(const struct nlattr *a, size_t n) { return a && a->nla_len == sizeof(*a) + n; }
static uint16_t u16(const void *p) {
    uint16_t v;
    memcpy(&v, p, 2);
    return ntohs(v);
}
static uint32_t u32(const void *p) {
    uint32_t v;
    memcpy(&v, p, 4);
    return ntohl(v);
}
static int tuple(const struct nlattr *a, struct dpi_ct_tuple *out) {
    if (!a)
        return 0;
    const struct nlattr *t[CTA_TUPLE_MAX + 1], *ip[CTA_IP_MAX + 1], *p[CTA_PROTO_MAX + 1];
    if (attrs(data(a), a->nla_len - sizeof(*a), t, CTA_TUPLE_MAX))
        return -1;
    if (!t[CTA_TUPLE_IP] || !t[CTA_TUPLE_PROTO])
        return 0;
    if (attrs(data(t[CTA_TUPLE_IP]), t[CTA_TUPLE_IP]->nla_len - sizeof(*a), ip, CTA_IP_MAX) ||
        attrs(data(t[CTA_TUPLE_PROTO]), t[CTA_TUPLE_PROTO]->nla_len - sizeof(*a), p, CTA_PROTO_MAX))
        return -1;
    if (!bytes(p[CTA_PROTO_NUM], 1) || !bytes(p[CTA_PROTO_SRC_PORT], 2) ||
        !bytes(p[CTA_PROTO_DST_PORT], 2))
        return 0;
    if (bytes(ip[CTA_IP_V4_SRC], 4) && bytes(ip[CTA_IP_V4_DST], 4)) {
        if (ip[CTA_IP_V6_SRC] || ip[CTA_IP_V6_DST])
            return -1;
        out->family = 4;
        memcpy(out->source, data(ip[CTA_IP_V4_SRC]), 4);
        memcpy(out->destination, data(ip[CTA_IP_V4_DST]), 4);
    } else if (bytes(ip[CTA_IP_V6_SRC], 16) && bytes(ip[CTA_IP_V6_DST], 16)) {
        if (ip[CTA_IP_V4_SRC] || ip[CTA_IP_V4_DST])
            return -1;
        out->family = 6;
        memcpy(out->source, data(ip[CTA_IP_V6_SRC]), 16);
        memcpy(out->destination, data(ip[CTA_IP_V6_DST]), 16);
    } else
        return 0;
    out->proto = *data(p[CTA_PROTO_NUM]);
    out->sport = u16(data(p[CTA_PROTO_SRC_PORT]));
    out->dport = u16(data(p[CTA_PROTO_DST_PORT]));
    return 1;
}
static uint64_t u64(const void *p) {
    const uint8_t *bytes = p;
    uint64_t value = 0;
    for (unsigned i = 0; i < 8; ++i)
        value = (value << 8) | bytes[i];
    return value;
}
static int counters(const struct nlattr *a, uint64_t *packets, uint64_t *amount) {
    if (!a)
        return 0;
    const struct nlattr *fields[CTA_COUNTERS_MAX + 1];
    if (attrs(data(a), a->nla_len - sizeof(*a), fields, CTA_COUNTERS_MAX))
        return -1;
    if (!bytes(fields[CTA_COUNTERS_PACKETS], 8) || !bytes(fields[CTA_COUNTERS_BYTES], 8))
        return 0;
    *packets = u64(data(fields[CTA_COUNTERS_PACKETS]));
    *amount = u64(data(fields[CTA_COUNTERS_BYTES]));
    return 1;
}
int dpi_ct_attributes(const void *b, size_t n, struct dpi_ct_snapshot *s) {
    memset(s, 0, sizeof(*s));
    const struct nlattr *a[CTA_MAX + 1];
    if (attrs(b, n, a, CTA_MAX))
        return -1;
    int original = tuple(a[CTA_TUPLE_ORIG], &s->original),
        reply = tuple(a[CTA_TUPLE_REPLY], &s->reply);
    if (original < 0 || reply < 0)
        return -1;
    if (a[CTA_ID]) {
        if (!bytes(a[CTA_ID], 4))
            return -1;
        s->id = u32(data(a[CTA_ID]));
    }
    if (a[CTA_ZONE]) {
        if (!bytes(a[CTA_ZONE], 2))
            return -1;
        s->zone = u16(data(a[CTA_ZONE]));
    }
    if (a[CTA_MARK]) {
        if (!bytes(a[CTA_MARK], 4))
            return -1;
        s->mark = u32(data(a[CTA_MARK]));
    }
    if (a[CTA_STATUS]) {
        if (!bytes(a[CTA_STATUS], 4))
            return -1;
        s->status = u32(data(a[CTA_STATUS]));
    }
    if (a[CTA_TIMEOUT]) {
        if (!bytes(a[CTA_TIMEOUT], 4))
            return -1;
        s->timeout = u32(data(a[CTA_TIMEOUT]));
    }
    int orig_count = counters(a[CTA_COUNTERS_ORIG], &s->original_packets, &s->original_bytes);
    int reply_count = counters(a[CTA_COUNTERS_REPLY], &s->reply_packets, &s->reply_bytes);
    if (orig_count < 0 || reply_count < 0)
        return -1;
    s->counters = orig_count == 1 && reply_count == 1;
    /* Empty seqadj/synproxy extensions can be allocated on ordinary UDP
     * rows created through ctnetlink. Active seq adjustment is a status bit. */
    s->complex = a[CTA_HELP] || a[CTA_TUPLE_MASTER] || a[CTA_SECMARK] || a[CTA_SECCTX];
    if (a[CTA_LABELS]) {
        if (!bytes(a[CTA_LABELS], sizeof(s->labels)))
            s->complex = true;
        else {
            s->labels_present = true;
            memcpy(s->labels, data(a[CTA_LABELS]), sizeof(s->labels));
        }
    }
    /* Original/reply direction-specific zones require a separate adapter. */
    const struct nlattr *zone_fields[CTA_TUPLE_MAX + 1];
    const struct nlattr *tuples[] = {a[CTA_TUPLE_ORIG], a[CTA_TUPLE_REPLY]};
    for (unsigned i = 0; i < 2; ++i)
        if (tuples[i]) {
            if (attrs(data(tuples[i]), tuples[i]->nla_len - sizeof(struct nlattr), zone_fields,
                      CTA_TUPLE_MAX))
                return -1;
            if (zone_fields[CTA_TUPLE_ZONE]) {
                if (!bytes(zone_fields[CTA_TUPLE_ZONE], 2))
                    return -1;
                if (u16(data(zone_fields[CTA_TUPLE_ZONE])) != s->zone)
                    s->complex = true;
            }
        }
    s->complete = original == 1 && reply == 1 && s->id && s->original.family == s->reply.family &&
                  s->original.proto == s->reply.proto;
    return s->complete ? 1 : 0;
}
int dpi_ct_decode(const void *b, size_t n, uint32_t *sequence, struct dpi_ct_snapshot *s) {
    if (n < NLMSG_HDRLEN + sizeof(struct nfgenmsg))
        return -1;
    const struct nlmsghdr *h = b;
    if (h->nlmsg_len > n || h->nlmsg_len < NLMSG_HDRLEN + sizeof(struct nfgenmsg) ||
        h->nlmsg_type != ((NFNL_SUBSYS_CTNETLINK << 8) | IPCTNL_MSG_CT_NEW))
        return -1;
    *sequence = h->nlmsg_seq;
    size_t offset = NLMSG_HDRLEN + sizeof(struct nfgenmsg);
    return dpi_ct_attributes((const uint8_t *)b + offset, h->nlmsg_len - offset, s);
}
static int add(struct dpi_ct_message *m, unsigned type, const void *p, size_t n) {
    size_t step = NLA_ALIGN(sizeof(struct nlattr) + n);
    if (step > sizeof(m->bytes) - m->length)
        return -1;
    struct nlattr *a = (struct nlattr *)(m->bytes + m->length);
    a->nla_type = (uint16_t)type;
    a->nla_len = (uint16_t)(sizeof(*a) + n);
    memcpy((uint8_t *)a + sizeof(*a), p, n);
    m->length += step;
    return 0;
}
static size_t nest(struct dpi_ct_message *m, unsigned type) {
    size_t off = m->length;
    if (add(m, type | NLA_F_NESTED, "", 0))
        return SIZE_MAX;
    return off;
}
static int end(struct dpi_ct_message *m, size_t off) {
    if (off == SIZE_MAX || m->length - off > UINT16_MAX)
        return -1;
    ((struct nlattr *)(m->bytes + off))->nla_len = (uint16_t)(m->length - off);
    return 0;
}
static int put_tuple(struct dpi_ct_message *m, unsigned kind, const struct dpi_ct_tuple *t) {
    size_t begin = nest(m, kind), ip = nest(m, CTA_TUPLE_IP);
    bool v6 = t->family == 6;
    if (add(m, v6 ? CTA_IP_V6_SRC : CTA_IP_V4_SRC, t->source, v6 ? 16 : 4) ||
        add(m, v6 ? CTA_IP_V6_DST : CTA_IP_V4_DST, t->destination, v6 ? 16 : 4) || end(m, ip))
        return -1;
    size_t proto = nest(m, CTA_TUPLE_PROTO);
    uint16_t sport = htons(t->sport), dport = htons(t->dport);
    return add(m, CTA_PROTO_NUM, &t->proto, 1) || add(m, CTA_PROTO_SRC_PORT, &sport, 2) ||
                   add(m, CTA_PROTO_DST_PORT, &dport, 2) || end(m, proto) || end(m, begin)
               ? -1
               : 0;
}
static void begin(struct dpi_ct_message *m, const struct dpi_ct_snapshot *s, uint16_t kind,
                  unsigned flags, uint32_t seq) {
    memset(m, 0, sizeof(*m));
    m->length = NLMSG_HDRLEN + sizeof(struct nfgenmsg);
    struct nlmsghdr *h = (struct nlmsghdr *)m->bytes;
    h->nlmsg_type = (uint16_t)((NFNL_SUBSYS_CTNETLINK << 8) | kind);
    h->nlmsg_flags = (uint16_t)(NLM_F_REQUEST | NLM_F_ACK | flags);
    h->nlmsg_seq = seq;
    struct nfgenmsg *g = (struct nfgenmsg *)(m->bytes + NLMSG_HDRLEN);
    g->nfgen_family = s->original.family == 4 ? AF_INET : AF_INET6;
}
static int finish(struct dpi_ct_message *m, const struct dpi_ct_snapshot *s) {
    uint16_t zone = htons(s->zone);
    if (s->zone && add(m, CTA_ZONE, &zone, 2))
        return -1;
    ((struct nlmsghdr *)m->bytes)->nlmsg_len = (uint32_t)m->length;
    return 0;
}
bool dpi_ct_source_nat_only(const struct dpi_ct_snapshot *s) {
    /* Stable Linux status bits: expected, seq-adj, dying, fixed timeout,
     * template/untracked/helper and software/hardware flow offload. */
    const uint32_t unsupported = (1u << 0) | (1u << 6) | (1u << 9) | (1u << 10) | (1u << 11) |
                                 (1u << 12) | (1u << 13) | (1u << 14) | (1u << 15);
    return s->complete && !s->complex && !(s->status & unsupported) && s->original.proto == 17 &&
           s->reply.proto == 17 && (s->original.family == 4 || s->original.family == 6) &&
           s->original.family == s->reply.family && s->original.sport && s->original.dport &&
           s->reply.dport && s->original.dport == s->reply.sport &&
           !memcmp(s->original.destination, s->reply.source, 16);
}
int dpi_ct_query(const struct dpi_ct_snapshot *s, bool remove, uint32_t seq,
                 struct dpi_ct_message *m) {
    if (!dpi_ct_source_nat_only(s) || !s->id)
        return -1;
    begin(m, s, remove ? IPCTNL_MSG_CT_DELETE : IPCTNL_MSG_CT_GET, 0, seq);
    uint32_t id = htonl(s->id);
    return put_tuple(m, CTA_TUPLE_ORIG, &s->original) || (remove && add(m, CTA_ID, &id, 4)) ||
                   finish(m, s)
               ? -1
               : 0;
}
int dpi_ct_create(const struct dpi_ct_snapshot *s, uint16_t port, uint32_t seq,
                  struct dpi_ct_message *m) {
    if (!dpi_ct_source_nat_only(s) || !port)
        return -1;
    begin(m, s, IPCTNL_MSG_CT_NEW, NLM_F_CREATE | NLM_F_EXCL, seq);
    struct dpi_ct_tuple inverted = s->original;
    memcpy(inverted.source, s->original.destination, 16);
    memcpy(inverted.destination, s->original.source, 16);
    inverted.sport = s->original.dport;
    inverted.dport = s->original.sport;
    uint32_t timeout = htonl(30), mark = htonl(s->mark);
    if (put_tuple(m, CTA_TUPLE_ORIG, &s->original) || put_tuple(m, CTA_TUPLE_REPLY, &inverted) ||
        add(m, CTA_TIMEOUT, &timeout, 4) || add(m, CTA_MARK, &mark, 4))
        return -1;
    if (s->labels_present && add(m, CTA_LABELS, s->labels, sizeof(s->labels)))
        return -1;
    size_t nat = nest(m, CTA_NAT_SRC);
    bool v6 = s->original.family == 6;
    if (add(m, v6 ? CTA_NAT_V6_MINIP : CTA_NAT_V4_MINIP, s->reply.destination, v6 ? 16 : 4))
        return -1;
    size_t proto = nest(m, CTA_NAT_PROTO);
    uint16_t value = htons(port);
    return add(m, CTA_PROTONAT_PORT_MIN, &value, 2) || add(m, CTA_PROTONAT_PORT_MAX, &value, 2) ||
                   end(m, proto) || end(m, nat) || finish(m, s)
               ? -1
               : 0;
}
