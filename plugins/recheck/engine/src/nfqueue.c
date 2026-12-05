#define _GNU_SOURCE
#include "nfqueue.h"
#include <arpa/inet.h>
#include <errno.h>
#include <linux/netlink.h>
#include <linux/netfilter.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_queue.h>
#include <linux/netfilter/nfnetlink_conntrack.h>
#include <linux/netfilter/nf_conntrack_common.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
static uint32_t read32(const void *p) { uint32_t v; memcpy(&v,p,4);return ntohl(v); }
static uint16_t read16(const void *p) { uint16_t v; memcpy(&v,p,2);return ntohs(v); }
static int attrs(const uint8_t *p,size_t n,const struct nlattr **out,unsigned max) {
    memset(out,0,(max+1)*sizeof(*out));
    while(n) {
        if(n<sizeof(struct nlattr)) return -1;
        const struct nlattr *a=(const struct nlattr *)p;
        if(a->nla_len<sizeof(*a) || a->nla_len>n) return -1;
        unsigned type=a->nla_type & NLA_TYPE_MASK;
        if(type<=max) {if(out[type])return -1;out[type]=a;}
        size_t step=NLA_ALIGN(a->nla_len);
        if(step>n) { if(a->nla_len==n)return 0;return -1; }
        p+=step;n-=step;
    }
    return 0;
}
static const uint8_t *data(const struct nlattr *a) {return (const uint8_t *)a+sizeof(*a);}
static bool bytes(const struct nlattr *a,size_t n) {return a && a->nla_len==sizeof(*a)+n;}
int dpi_nfq_decode(const void *message,size_t length,struct dpi_nfq_packet *p) {
    memset(p,0,sizeof(*p));
    if(length<NLMSG_HDRLEN+sizeof(struct nfgenmsg)) return -1;
    const struct nlmsghdr *h=message;
    if(h->nlmsg_len>length || h->nlmsg_len<NLMSG_HDRLEN+sizeof(struct nfgenmsg) ||
       h->nlmsg_type != ((NFNL_SUBSYS_QUEUE<<8)|NFQNL_MSG_PACKET))return -1;
    const struct nlattr *a[NFQA_MAX+1];
    size_t off=NLMSG_HDRLEN+sizeof(struct nfgenmsg);
    if(attrs((const uint8_t *)message+off,h->nlmsg_len-off,a,NFQA_MAX))return -1;
    if(!bytes(a[NFQA_PACKET_HDR],sizeof(struct nfqnl_msg_packet_hdr)))return -1;
    p->id=read32(data(a[NFQA_PACKET_HDR]));p->has_id=true;
    if(a[NFQA_MARK]) {if(!bytes(a[NFQA_MARK],4))return -1;p->mark=read32(data(a[NFQA_MARK]));}
    if(a[NFQA_SKB_INFO]) {if(!bytes(a[NFQA_SKB_INFO],4))return -1;p->skb_info=read32(data(a[NFQA_SKB_INFO]));}
    if(a[NFQA_CAP_LEN]) {if(!bytes(a[NFQA_CAP_LEN],4))return -1;p->captured_length=read32(data(a[NFQA_CAP_LEN]));}
    if(a[NFQA_PAYLOAD]) {p->payload=data(a[NFQA_PAYLOAD]);p->length=a[NFQA_PAYLOAD]->nla_len-sizeof(struct nlattr);}
    if(a[NFQA_CT] && bytes(a[NFQA_CT_INFO],4)) {
        const struct nlattr *ct[CTA_MAX+1];
        if(attrs(data(a[NFQA_CT]),a[NFQA_CT]->nla_len-sizeof(struct nlattr),ct,CTA_MAX))return -1;
        if(dpi_ct_attributes(data(a[NFQA_CT]),a[NFQA_CT]->nla_len-sizeof(struct nlattr),&p->ct)<0)return -1;
        uint32_t info=read32(data(a[NFQA_CT_INFO]));
        if(bytes(ct[CTA_ID],4) && info<IP_CT_NUMBER) {
            uint16_t zone=bytes(ct[CTA_ZONE],2) ? read16(data(ct[CTA_ZONE])) : 0;
            p->flow_id=((uint64_t)zone<<32)|read32(data(ct[CTA_ID]));
            p->tracked=true;p->reply=info>=IP_CT_IS_REPLY;
        }
        if(ct[CTA_TUPLE_ORIG]) {
            const struct nlattr *tuple[CTA_TUPLE_MAX+1],*ip[CTA_IP_MAX+1],*proto[CTA_PROTO_MAX+1];
            if(attrs(data(ct[CTA_TUPLE_ORIG]),ct[CTA_TUPLE_ORIG]->nla_len-sizeof(struct nlattr),tuple,CTA_TUPLE_MAX))return -1;
            if(tuple[CTA_TUPLE_IP]&&tuple[CTA_TUPLE_PROTO]){
                if(attrs(data(tuple[CTA_TUPLE_IP]),tuple[CTA_TUPLE_IP]->nla_len-sizeof(struct nlattr),ip,CTA_IP_MAX)||
                   attrs(data(tuple[CTA_TUPLE_PROTO]),tuple[CTA_TUPLE_PROTO]->nla_len-sizeof(struct nlattr),proto,CTA_PROTO_MAX))return -1;
                if(bytes(proto[CTA_PROTO_NUM],1)&&(*data(proto[CTA_PROTO_NUM])==6||*data(proto[CTA_PROTO_NUM])==17)&&bytes(proto[CTA_PROTO_SRC_PORT],2)){
                    if(bytes(ip[CTA_IP_V4_SRC],4)){p->original_family=4;memcpy(p->original_source,data(ip[CTA_IP_V4_SRC]),4);}
                    else if(bytes(ip[CTA_IP_V6_SRC],16)){p->original_family=6;memcpy(p->original_source,data(ip[CTA_IP_V6_SRC]),16);}
                    p->original_tuple=p->original_family!=0;p->original_sport=read16(data(proto[CTA_PROTO_SRC_PORT]));
                }
            }
        }
    }
    return 0;
}
struct message { _Alignas(8) uint8_t b[4096+128]; };
static struct nlmsghdr *begin(struct message *m,uint16_t type,uint16_t queue,uint32_t seq,unsigned flags) {
    memset(m,0,sizeof(*m));struct nlmsghdr *h=(struct nlmsghdr *)m->b;
    h->nlmsg_len=NLMSG_HDRLEN+sizeof(struct nfgenmsg);
    h->nlmsg_type=(NFNL_SUBSYS_QUEUE<<8)|type;h->nlmsg_flags=NLM_F_REQUEST|flags;h->nlmsg_seq=seq;
    struct nfgenmsg *g=(struct nfgenmsg *)(m->b+NLMSG_HDRLEN);
    g->nfgen_family=AF_UNSPEC;g->version=NFNETLINK_V0;g->res_id=htons(queue);return h;
}
static void add(struct message *m,unsigned type,const void *p,size_t n) {
    struct nlmsghdr *h=(struct nlmsghdr *)m->b;
    struct nlattr *a=(struct nlattr *)(m->b+h->nlmsg_len);
    a->nla_type=(uint16_t)type;a->nla_len=(uint16_t)(sizeof(*a)+n);memcpy((uint8_t *)a+sizeof(*a),p,n);
    h->nlmsg_len+=NLA_ALIGN(a->nla_len);
}
static int send_message(int fd,struct message *m) {
    struct sockaddr_nl kernel={.nl_family=AF_NETLINK};struct nlmsghdr *h=(struct nlmsghdr *)m->b;
    return sendto(fd,m->b,h->nlmsg_len,0,(struct sockaddr *)&kernel,sizeof(kernel))==(ssize_t)h->nlmsg_len ? 0 : -1;
}
static int config(struct dpi_nfqueue *q,struct message *m) {
    uint32_t expected=q->seq;
    if(send_message(q->fd,m))return -1;
    _Alignas(8) uint8_t response[DPI_NFQ_BUFFER];
    /* An already installed queue rule may deliver traffic before the ACK.
     * Pass those packets instead of treating them as a configuration failure. */
    for(unsigned batches=0;batches<64;++batches){
        struct sockaddr_nl sender={0};struct iovec iov={.iov_base=response,.iov_len=sizeof(response)};
        struct msghdr msg={.msg_name=&sender,.msg_namelen=sizeof(sender),.msg_iov=&iov,.msg_iovlen=1};
        ssize_t n=recvmsg(q->fd,&msg,0);
        if(n<0){if(errno==EINTR)continue;return -1;}
        if(sender.nl_pid||(msg.msg_flags&MSG_TRUNC)){errno=EPROTO;return -1;}
        bool acknowledged=false;size_t off=0;
        while((size_t)n-off>=sizeof(struct nlmsghdr)){
            struct nlmsghdr *h=(struct nlmsghdr *)(response+off);
            if(h->nlmsg_len<sizeof(*h)||h->nlmsg_len>(size_t)n-off){errno=EPROTO;return -1;}
            if(h->nlmsg_type==NLMSG_ERROR&&h->nlmsg_seq==expected){
                if(h->nlmsg_len<NLMSG_LENGTH(sizeof(struct nlmsgerr))){errno=EPROTO;return -1;}
                const struct nlmsgerr *e=NLMSG_DATA(h);
                if(e->error){errno=-e->error;return -1;}
                acknowledged=true;
            }else{
                struct dpi_nfq_packet p;
                (void)dpi_nfq_decode(h,h->nlmsg_len,&p);
                if(!p.has_id){errno=EPROTO;return -1;}
                struct message verdict;begin(&verdict,NFQNL_MSG_VERDICT,q->number,++q->seq,0);
                struct nfqnl_msg_verdict_hdr v={.verdict=htonl(NF_ACCEPT),.id=htonl(p.id)};
                add(&verdict,NFQA_VERDICT_HDR,&v,sizeof(v));if(send_message(q->fd,&verdict))return -1;
            }
            size_t step=NLMSG_ALIGN(h->nlmsg_len);if(step>(size_t)n-off)break;off+=step;
        }
        if(acknowledged)return 0;
    }
    errno=ETIMEDOUT;return -1;
}

int dpi_nfq_open_ex(struct dpi_nfqueue *q,uint16_t number,uint32_t copy_range,uint32_t queue_length,bool fail_open) {
    memset(q,0,sizeof(*q));q->fd=-1;q->number=number;
    if(copy_range<40||copy_range>65535||!queue_length){errno=EINVAL;return -1;}
    int fd=socket(AF_NETLINK,SOCK_RAW|SOCK_CLOEXEC,NETLINK_NETFILTER);if(fd<0)return -1;
    q->fd=fd;struct sockaddr_nl address={.nl_family=AF_NETLINK};
    /* Буфер сокета держит всю очередь: пакет, не влезший в него, ядро отбрасывает
     * так же, как при переполнении очереди. Средний пакет — около 2 КБ. */
    struct timeval timeout={.tv_sec=2};
    uint64_t want=(uint64_t)queue_length*(copy_range<=128?256u:2048u);
    int receive=want<16384?16384:want>16u*1024*1024?16*1024*1024:(int)want;
    if(bind(fd,(struct sockaddr *)&address,sizeof(address)) ||
       setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&timeout,sizeof(timeout)))goto fail;
    /* Лимит rmem_max обходится правом CAP_NET_ADMIN, которое очередь и так требует. */
    if(setsockopt(fd,SOL_SOCKET,SO_RCVBUFFORCE,&receive,sizeof(receive))&&
       setsockopt(fd,SOL_SOCKET,SO_RCVBUF,&receive,sizeof(receive)))goto fail;
    struct message m;begin(&m,NFQNL_MSG_CONFIG,number,++q->seq,NLM_F_ACK);
    struct nfqnl_msg_config_cmd cmd={.command=NFQNL_CFG_CMD_BIND,.pf=htons(AF_INET)};
    add(&m,NFQA_CFG_CMD,&cmd,sizeof(cmd));if(config(q,&m))goto fail;
    begin(&m,NFQNL_MSG_CONFIG,number,++q->seq,NLM_F_ACK);
    struct nfqnl_msg_config_params params={.copy_range=htonl(copy_range),.copy_mode=NFQNL_COPY_PACKET};
    uint32_t max=htonl(queue_length),flags=htonl((fail_open?NFQA_CFG_F_FAIL_OPEN:0)|NFQA_CFG_F_CONNTRACK),mask=htonl(NFQA_CFG_F_FAIL_OPEN|NFQA_CFG_F_CONNTRACK);
    add(&m,NFQA_CFG_PARAMS,&params,sizeof(params));add(&m,NFQA_CFG_QUEUE_MAXLEN,&max,4);
    add(&m,NFQA_CFG_MASK,&mask,4);add(&m,NFQA_CFG_FLAGS,&flags,4);if(config(q,&m))goto fail;
    return 0;
fail: {int saved=errno;dpi_nfq_close(q);errno=saved;return -1;}
}
int dpi_nfq_open_range(struct dpi_nfqueue *q,uint16_t number,uint32_t copy_range) {
    return dpi_nfq_open_ex(q,number,copy_range,DPI_NFQ_QUEUE_LEN,copy_range<=128);
}
int dpi_nfq_open(struct dpi_nfqueue *q,uint16_t number){return dpi_nfq_open_ex(q,number,65535,DPI_NFQ_QUEUE_LEN,false);}
void dpi_nfq_close(struct dpi_nfqueue *q) {if(q->fd>=0)close(q->fd);q->fd=-1;free(q->out);q->out=NULL;q->out_length=q->out_capacity=0;}
/* Сообщение вердикта пишется сразу в буфер отправки, без шаблона на 4 КБ. */
static int flush(struct dpi_nfqueue *q) {
    if(!q->out_length)return 0;
    struct sockaddr_nl kernel={.nl_family=AF_NETLINK};
    ssize_t sent=sendto(q->fd,q->out,q->out_length,0,(struct sockaddr *)&kernel,sizeof(kernel));
    bool whole=sent==(ssize_t)q->out_length;q->out_length=0;++q->flushes;
    return whole?0:-1;
}
int dpi_nfq_flush(struct dpi_nfqueue *q) {return flush(q);}
static uint8_t *reserve(struct dpi_nfqueue *q,size_t n) {
    if(q->out_length+n>q->out_capacity){
        if(q->out_length&&flush(q))return NULL;
        if(n>q->out_capacity){size_t capacity=n>8192?n:8192;uint8_t *grown=realloc(q->out,capacity);if(!grown){errno=ENOMEM;return NULL;}q->out=grown;q->out_capacity=capacity;}
    }
    return q->out+q->out_length;
}
static int queue_verdict(struct dpi_nfqueue *q,uint32_t id,unsigned verdict,const uint8_t *packet,size_t length) {
    size_t attr=sizeof(struct nlattr)+sizeof(struct nfqnl_msg_verdict_hdr);
    size_t total=NLMSG_HDRLEN+sizeof(struct nfgenmsg)+NLA_ALIGN(attr)+(packet?sizeof(struct nlattr)+NLA_ALIGN(length):0);
    uint8_t *b=reserve(q,total);if(!b)return -1;
    memset(b,0,total);
    struct nlmsghdr *h=(struct nlmsghdr *)b;
    h->nlmsg_len=(uint32_t)(NLMSG_HDRLEN+sizeof(struct nfgenmsg)+NLA_ALIGN(attr));
    h->nlmsg_type=(NFNL_SUBSYS_QUEUE<<8)|NFQNL_MSG_VERDICT;h->nlmsg_flags=NLM_F_REQUEST;h->nlmsg_seq=++q->seq;
    struct nfgenmsg *g=(struct nfgenmsg *)(b+NLMSG_HDRLEN);
    g->nfgen_family=AF_UNSPEC;g->version=NFNETLINK_V0;g->res_id=htons(q->number);
    struct nlattr *a=(struct nlattr *)(b+h->nlmsg_len-NLA_ALIGN(attr));
    a->nla_type=NFQA_VERDICT_HDR;a->nla_len=(uint16_t)attr;
    struct nfqnl_msg_verdict_hdr v={.verdict=htonl(verdict),.id=htonl(id)};memcpy((uint8_t *)a+sizeof(*a),&v,sizeof(v));
    if(packet){struct nlattr *pa=(struct nlattr *)(b+h->nlmsg_len);
        pa->nla_type=NFQA_PAYLOAD;pa->nla_len=(uint16_t)(sizeof(*pa)+length);memcpy((uint8_t *)pa+sizeof(*pa),packet,length);
        h->nlmsg_len=(uint32_t)total;}
    q->out_length+=total;++q->verdicts;
    /* Вне прохода чтения (отложенный пакет) вердикт уходит сразу. */
    return q->batching?0:flush(q);
}
int dpi_nfq_verdict(struct dpi_nfqueue *q,uint32_t id,unsigned verdict) {
    if(verdict!=NF_DROP&&verdict!=NF_ACCEPT){errno=EINVAL;return -1;}
    return queue_verdict(q,id,verdict,NULL,0);
}
int dpi_nfq_replace(struct dpi_nfqueue *q,uint32_t id,const uint8_t *packet,size_t length) {
    if(!packet||length<20||length>4096){errno=EINVAL;return -1;}
    return queue_verdict(q,id,NF_ACCEPT,packet,length);
}
static int dpi_nfq_dispatch(struct dpi_nfqueue *,void *,size_t,dpi_nfq_fn,void *,unsigned *);
/* Одна датаграмма netlink — один пакет, поэтому проход читает их подряд, пока
 * сокет не опустеет или не накопится DPI_NFQ_BATCH, и отдаёт все вердикты
 * одним sendto. Читается всегда в тот же буфер: пакет разобран до следующего. */
int dpi_nfq_read(struct dpi_nfqueue *q,void *buffer,size_t size,dpi_nfq_fn fn,void *ctx) {
    unsigned total=0;int status=0;q->batching=true;
    for(unsigned round=0;round<DPI_NFQ_BATCH;++round){
        struct sockaddr_nl sender={0};struct iovec iov={.iov_base=buffer,.iov_len=size};
        struct msghdr msg={.msg_name=&sender,.msg_namelen=sizeof(sender),.msg_iov=&iov,.msg_iovlen=1};
        ssize_t n=recvmsg(q->fd,&msg,MSG_DONTWAIT);
        if(n<0) {if(errno==EAGAIN||errno==EWOULDBLOCK)break;if(errno==ENOBUFS){++q->overruns;break;}status=-1;break;}
        if((msg.msg_flags&MSG_TRUNC)||sender.nl_pid) {++q->invalid;errno=EMSGSIZE;status=-1;break;}
        unsigned count=0;
        int dispatched=dpi_nfq_dispatch(q,buffer,(size_t)n,fn,ctx,&count);
        total+=count;
        if(dispatched){status=-1;break;}
    }
    q->batching=false;
    int saved=errno;
    if(flush(q))status=-1;
    else if(status)errno=saved;
    return status?-1:(int)total;
}
static int dpi_nfq_dispatch(struct dpi_nfqueue *q,void *buffer,size_t n,dpi_nfq_fn fn,void *ctx,unsigned *counted) {
    unsigned count=0;size_t off=0;
    while(n-off>=sizeof(struct nlmsghdr)) {
        struct nlmsghdr *h=(struct nlmsghdr *)((uint8_t *)buffer+off);
        if(h->nlmsg_len<sizeof(*h)||h->nlmsg_len>n-off){errno=EPROTO;*counted=count;return -1;}
        struct dpi_nfq_packet p;
        int valid=dpi_nfq_decode(h,h->nlmsg_len,&p);
        if(valid)++q->invalid;
        if(!p.has_id) {errno=EPROTO;*counted=count;return -1;} /* close queue rather than strand unidentified packets */
        int verdict=valid ? NF_ACCEPT : fn(ctx,&p);
        if(verdict!=DPI_NFQ_DEFER&&dpi_nfq_verdict(q,p.id,verdict==NF_DROP?NF_DROP:NF_ACCEPT)){*counted=count;return -1;}
        ++q->received;++count;
        size_t step=NLMSG_ALIGN(h->nlmsg_len);if(step>n-off)break;off+=step;
    }
    *counted=count;return 0;
}
