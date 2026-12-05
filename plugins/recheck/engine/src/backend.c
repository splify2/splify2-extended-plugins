#define _GNU_SOURCE
#include "backend.h"
#include "../vendor/zapret2/tls_seed.h"
#include "../vendor/zapret2/stun_seed.h"
#include "../vendor/zapret2/google_tls_seed.h"
#include "../vendor/zapret2/dbank_seed.h"
#include "udp.h"
#include <sys/random.h>
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/tcp.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>
extern uint8_t *dpi_zapret_tcp_find_option(struct tcphdr *, uint8_t);
static uint16_t be16(const uint8_t *p) {return (uint16_t)((unsigned)p[0]<<8|p[1]);}
static void put16(uint8_t *p,uint16_t v) {p[0]=(uint8_t)(v>>8);p[1]=(uint8_t)v;}
static void put32(uint8_t *p,uint32_t v) {p[0]=(uint8_t)(v>>24);p[1]=(uint8_t)(v>>16);p[2]=(uint8_t)(v>>8);p[3]=(uint8_t)v;}
static uint32_t sum(const uint8_t *p,size_t n,uint32_t s) {
    while(n>=2){s+=be16(p);p+=2;n-=2;}if(n)s+=(uint32_t)*p<<8;return s;
}
static uint16_t finish(uint32_t s) {while(s>>16)s=(s&65535)+(s>>16);return (uint16_t)~s;}
int dpi_packet_checksums(uint8_t *b,size_t n) {
    struct pkt p;if(pkt_parse(b,n,&p))return -1;
    size_t l4;
    /* The TCP header offset is found from IP headers, not from a fixed payload offset. */
    if(p.family==4)l4=(b[0]&15u)*4;
    else {
        l4=40;uint8_t next=b[6];
        while(next==0||next==43||next==60||next==51){size_t step=next==51?((size_t)b[l4+1]+2)*4:((size_t)b[l4+1]+1)*8;next=b[l4];l4+=step;}
    }
    size_t total=p.family==4?be16(b+2):40u+be16(b+4), transport=total-l4;
    size_t check=p.proto==6 ? l4+16 : l4+6;b[check]=b[check+1]=0;
    uint32_t s=p.family==4?sum(b+12,8,0):sum(b+8,32,0);
    s+=(uint32_t)transport+p.proto;s=sum(b+l4,transport,s);
    uint16_t value=finish(s);if(p.proto==17 && !value)value=65535;put16(b+check,value);
    if(p.family==4){b[10]=b[11]=0;put16(b+10,finish(sum(b,l4,0)));}
    return 0;
}
bool dpi_backend_supported(const struct dpi_recipe *r,uint8_t proto) {
    if(!dpi_recipe_valid(r,proto))return false;
    if(proto==17){if(r->mods[0].kind==DPI_MOD_FAKE_STUN)
            return r->count==1||(r->count==2&&r->mods[1].kind==DPI_MOD_FAKE_QUIC);
        unsigned originals=0;bool saw_original=false;
        for(unsigned i=0;i<r->count;++i){const struct dpi_modification *m=&r->mods[i];
            if(m->kind==DPI_MOD_QUIC_SPLIT||m->kind==DPI_MOD_QUIC_DISORDER){if(++originals>1)return false;saw_original=true;}
            else if(m->kind!=DPI_MOD_FAKE_QUIC||saw_original)return false;}
        return true;
    }
    if(proto!=6)return false;
    if(r->count==1&&r->mods[0].kind==DPI_MOD_IPFRAG)return true;
    if(r->count==1&&r->mods[0].kind==DPI_MOD_HOSTFAKE)return r->mods[0].fooling&&!(r->mods[0].fooling&~15u)&&r->mods[0].repeats<=4;
    unsigned originals=0;bool saw_original=false;
    for(unsigned i=0;i<r->count;++i){
        const struct dpi_modification *m=&r->mods[i];
        if(m->kind==DPI_MOD_SPLIT||m->kind==DPI_MOD_DISORDER||m->kind==DPI_MOD_HOSTFAKE){if(++originals>1)return false;saw_original=true;
            if(m->kind==DPI_MOD_HOSTFAKE&&(!m->fooling||(m->fooling&~15u)))return false;}
        else if(m->kind==DPI_MOD_FAKE_TLS){if(saw_original||!m->fooling)return false;}
        else return false;
    }
    return true;
}
uint8_t dpi_backend_client_capabilities(const struct pkt *p) {
    if(p->proto!=6||!p->tcp_header_len)return 0;
    uint8_t caps=(p->tcp_options&PKT_TCP_OPTIONS_VALID)?4:0;
    if(p->tcp_options&PKT_TCP_TIMESTAMP)caps|=1;
    if((p->tcp_options&PKT_TCP_OPTIONS_VALID)&&!(p->tcp_options&PKT_TCP_MD5)&&p->tcp_header_len<=40)caps|=2;
    return caps;
}
bool dpi_backend_client_supported(const struct dpi_recipe *r,const struct pkt *p) {
    if(!dpi_backend_supported(r,p->proto))return false;
    if(p->proto!=6)return true;
    if(!(p->tcp_options&PKT_TCP_OPTIONS_VALID))return false;
    for(unsigned i=0;i<r->count;++i){unsigned fool=r->mods[i].fooling;
        if((fool&(DPI_FOOL_TS|DPI_FOOL_MD5))&&!(p->tcp_options&PKT_TCP_OPTIONS_VALID))return false;
        if((fool&DPI_FOOL_TS)&&!(p->tcp_options&PKT_TCP_TIMESTAMP))return false;
        if((fool&DPI_FOOL_MD5)&&((p->tcp_options&PKT_TCP_MD5)||p->tcp_header_len>40))return false;
        if((p->tcp_options&PKT_TCP_MD5)&&(r->mods[i].kind==DPI_MOD_SPLIT||
           r->mods[i].kind==DPI_MOD_DISORDER||r->mods[i].kind==DPI_MOD_HOSTFAKE))return false;
    }
    return true;
}
static void fake_host(uint8_t *out,size_t len) {
    memset(out,'a',len);
    if(len>=11){memcpy(out+len-11,"example.org",11);if(len>12)out[len-12]='.';
        size_t prefix=len>12?len-12:0;
        for(size_t i=63;i<prefix;i+=64)out[i+1==prefix?i-1:i]='.';}
    else if(len>=4)memcpy(out+len-3,".ru",3);
}
static int reconstruct(struct dpi_generated *g,const uint8_t *b,const struct pkt *p,size_t offset,size_t bytes,
                       size_t tcp_header_extra,uint32_t seq_delta) {
    size_t prefix=(size_t)(p->pl-b),l4;
    /* TCP options mean prefix-20 is not the TCP start; derive from payload pointer
     * by using validated IP header chain. */
    l4=p->family==4?(size_t)(b[0]&15)*4:40;
    if(p->family==6){uint8_t next=b[6];while(next!=6){size_t step=next==51?((size_t)b[l4+1]+2)*4:((size_t)b[l4+1]+1)*8;next=b[l4];l4+=step;}}
    size_t tcp_length=prefix-l4;
    if(prefix+tcp_header_extra+bytes>DPI_BACKEND_PACKET||tcp_length+tcp_header_extra>60)return -1;
    memcpy(g->data,b,prefix);memset(g->data+prefix,0,tcp_header_extra);
    memcpy(g->data+prefix+tcp_header_extra,p->pl+offset,bytes);
    g->length=prefix+tcp_header_extra+bytes;
    put32(g->data+l4+4,p->seq+(uint32_t)offset+seq_delta);
    g->data[l4+12]=(uint8_t)((g->data[l4+12]&15)|((tcp_length+tcp_header_extra)/4)<<4);
    /* PSH remains only on the final original piece. SYN/FIN/URG are rejected upstream. */
    if(offset+bytes<p->pl_len)g->data[l4+13]&=(uint8_t)~0x08;
    if(p->family==4)put16(g->data+2,(uint16_t)g->length);
    else put16(g->data+4,(uint16_t)(g->length-40));
    return dpi_packet_checksums(g->data,g->length);
}
static int original_piece(struct dpi_generated *g,const uint8_t *b,const struct pkt *p,size_t offset,size_t bytes,unsigned overlap,unsigned position) {
    if(reconstruct(g,b,p,offset,bytes,0,0))return -1;
    if(overlap&&offset==0){
        size_t prefix=(size_t)(p->pl-b),l4=p->family==4?(b[0]&15u)*4:40;
        if(p->family==6){uint8_t next=b[6];while(next!=6){size_t step=next==51?((size_t)b[l4+1]+2)*4:((size_t)b[l4+1]+1)*8;next=b[l4];l4+=step;}}
        if(overlap>1024||overlap>DPI_BACKEND_PACKET-g->length)return -1;
        memmove(g->data+prefix+overlap,g->data+prefix,g->length-prefix);
        const uint8_t *pat=NULL;size_t len=0;
        if(position==DPI_POS_STUN_1){pat=dpi_stun_seed;len=sizeof(dpi_stun_seed);}
        else if(position==DPI_POS_GOOGLE_1||position==DPI_POS_GOOGLE_2){pat=dpi_google_tls_seed;len=sizeof(dpi_google_tls_seed);}
        for(unsigned k=0;k<overlap;++k)g->data[prefix+k]=pat?pat[k%len]:0;
        g->length+=overlap;put32(g->data+l4+4,p->seq-overlap);
        if(p->family==4)put16(g->data+2,(uint16_t)g->length);else put16(g->data+4,(uint16_t)(g->length-40));
        return dpi_packet_checksums(g->data,g->length);
    }
    return 0;
}
int dpi_backend_reset(const struct pkt *p,const uint8_t client[16],uint16_t port,struct dpi_generated *g) {
    if(p->proto!=6||!(p->tcp_flags&PKT_F_ACK)||!port||(p->family!=4&&p->family!=6))return -1;
    size_t ip=p->family==4?20:40;memset(g->data,0,ip+20);g->length=ip+20;
    if(p->family==4){g->data[0]=0x45;put16(g->data+2,(uint16_t)g->length);g->data[8]=64;g->data[9]=6;memcpy(g->data+12,p->dst,4);memcpy(g->data+16,client,4);}
    else {g->data[0]=0x60;put16(g->data+4,20);g->data[6]=6;g->data[7]=64;memcpy(g->data+8,p->dst,16);memcpy(g->data+24,client,16);}
    put16(g->data+ip,p->dport);put16(g->data+ip+2,port);put32(g->data+ip+4,p->ack);
    g->data[ip+12]=0x50;g->data[ip+13]=PKT_F_RST;return dpi_packet_checksums(g->data,g->length);
}
int dpi_backend_cut(const uint8_t *b,size_t n,const struct dpi_recipe *r,size_t cut,size_t extension_cut,struct dpi_batch *batch) {
    batch->count=0;batch->drop_original=false;struct pkt p;
    if(pkt_parse(b,n,&p)||p.proto!=6||n>DPI_BACKEND_PACKET||
       (p.tcp_flags&(PKT_F_SYN|PKT_F_FIN|PKT_F_RST|0x20)))return 0;
    if(r->count!=1||(r->mods[0].kind!=DPI_MOD_SPLIT&&r->mods[0].kind!=DPI_MOD_DISORDER)||
       dpi_recipe_extended(r)||!dpi_backend_client_supported(r,&p))return 0;
    if(r->mods[0].position)cut=extension_cut;
    if(r->mods[0].position==2||!cut||cut>=p.pl_len)return 0;
    size_t offsets[2]={0,cut},sizes[2]={cut,p.pl_len-cut};
    for(unsigned j=0;j<2;++j){unsigned k=r->mods[0].kind==DPI_MOD_DISORDER?1-j:j;
        if(original_piece(&batch->packets[j],b,&p,offsets[k],sizes[k],r->mods[0].overlap,r->mods[0].position))return 0;}
    batch->count=2;batch->drop_original=true;return 1;
}
static int append_original(struct dpi_batch *batch,const uint8_t *b,const struct pkt *p,size_t off,size_t bytes) {
    size_t prefix=(size_t)(p->pl-b);if(prefix>=1400)return -1;
    size_t capacity=1400-prefix;
    while(bytes){size_t part=bytes<capacity?bytes:capacity;
        if(batch->count==DPI_BACKEND_BATCH||reconstruct(&batch->packets[batch->count],b,p,off,part,0,0))return -1;
        ++batch->count;off+=part;bytes-=part;
    }
    return 0;
}
int dpi_backend_tail(const uint8_t *b,size_t n,size_t offset,struct dpi_batch *batch) {
    batch->count=0;batch->drop_original=false;struct pkt p;
    if(pkt_parse(b,n,&p)||p.proto!=6||offset>=p.pl_len)return 0;
    return append_original(batch,b,&p,offset,p.pl_len-offset)?-1:1;
}
/* Шаблон genhost в zapret2: хвост шаблона либо буквенно-цифровая метка перед ним. */
static int google_host(uint8_t *out,size_t len) {
    static const char suffix[]=".google.com",alphabet[]="abcdefghijklmnopqrstuvwxyz0123456789";
    size_t tail=sizeof(suffix)-1;
    if(len<=tail){memcpy(out,suffix+tail-len,len);return 0;}
    size_t label=len-tail;
    if(getrandom(out,label,GRND_NONBLOCK)!=(ssize_t)label)return -1;
    for(size_t i=0;i<label;++i)out[i]=(uint8_t)alphabet[out[i]%(i?36:26)];
    memcpy(out+label,suffix,tail);
    return 0;
}
static int hostfake(const uint8_t *b,const struct pkt *p,const struct dpi_recipe *r,size_t host,size_t len,struct dpi_batch *batch) {
    size_t prefix=(size_t)(p->pl-b),l4=p->family==4?(b[0]&15u)*4:40;
    if(p->family==6){uint8_t next=b[6];while(next!=6){size_t step=next==51?((size_t)b[l4+1]+2)*4:((size_t)b[l4+1]+1)*8;next=b[l4];l4+=step;}}
    size_t hn=prefix-l4;_Alignas(8) uint8_t header[60];memcpy(header,b+l4,hn);
    const struct dpi_modification *m=&r->mods[0];size_t extra=m->fooling&DPI_FOOL_MD5?20:0;
    if(hn+extra>60||(extra&&dpi_zapret_tcp_find_option((struct tcphdr *)header,19)))return 0;
    if(append_original(batch,b,p,0,host))return -1;
    unsigned fake_start=batch->count;
    for(unsigned i=0;i<r->mods[0].repeats;++i){if(batch->count==DPI_BACKEND_BATCH)return -1;
        struct dpi_generated *g=&batch->packets[batch->count];
        uint32_t delta=m->fooling&DPI_FOOL_BADSEQ?(uint32_t)-10000:0;
        if(reconstruct(g,b,p,host,len,extra,delta))return 0;
        if(extra){
        size_t insert=20;
        while(insert<hn){uint8_t kind=header[insert];if(!kind)break;if(kind==1){++insert;continue;}
            if(insert+2>hn||header[insert+1]<2||header[insert+1]>hn-insert)return 0;
            insert+=header[insert+1];}
        memmove(g->data+l4+insert+20,g->data+l4+insert,hn-insert);
        uint8_t *option=g->data+l4+insert;option[0]=19;option[1]=18;memset(option+2,0x42,16);option[18]=option[19]=1;
        }
        if(m->fooling&DPI_FOOL_TS){uint8_t *option=dpi_zapret_tcp_find_option((struct tcphdr *)(g->data+l4),8);
            if(!option||option[1]!=10)return 0;
            uint32_t ts=(uint32_t)option[2]<<24|(uint32_t)option[3]<<16|(uint32_t)option[4]<<8|option[5];
            put32(option+2,ts-(m->position==DPI_HOST_GOOGLE_TS?600000u:10000u));
        }
        if(m->position==DPI_HOST_GOOGLE_TS){if(google_host(g->data+prefix+extra,len))return -1;}
        else if(m->position&&len>=8){uint8_t *name=g->data+prefix+extra;memset(name,'a',len);memcpy(name+len-7,"ozon.ru",7);if(len>8)name[len-8]='.';for(size_t k=63;k+8<len;k+=64)name[k]='.';}
        else fake_host(g->data+prefix+extra,len);
        if(dpi_packet_checksums(g->data,g->length))return -1;
        if(m->fooling&DPI_FOOL_BADSUM)g->data[l4+16]^=0x80;
        ++batch->count;
    }
    if(append_original(batch,b,p,host,len))return -1;
    /* Повторяем тот же ложный сегмент после настоящего имени, перед остатком. */
    for(unsigned i=0;i<m->repeats;++i){
        if(batch->count==DPI_BACKEND_BATCH)return -1;
        batch->packets[batch->count++]=batch->packets[fake_start+i];
    }
    if(append_original(batch,b,p,host+len,p->pl_len-host-len))return -1;
    batch->drop_original=true;return 1;
}
int dpi_udp_raw_repeat(const uint8_t *b,const struct pkt *p,const uint8_t *body,size_t n,unsigned repeats,struct dpi_batch *batch) {
    size_t prefix=(size_t)(p->pl-b);
    if(!repeats||batch->count>DPI_BACKEND_BATCH||repeats>DPI_BACKEND_BATCH-batch->count||prefix<8||
       prefix>DPI_BACKEND_PACKET||n>DPI_BACKEND_PACKET-prefix)return -1;
    unsigned first=batch->count;
    struct dpi_generated *g=&batch->packets[first];
    g->length=prefix+n;memcpy(g->data,b,prefix);memcpy(g->data+prefix,body,n);
    put16(g->data+prefix-4,(uint16_t)(8+n));
    if(p->family==4)put16(g->data+2,(uint16_t)g->length);else put16(g->data+4,(uint16_t)(g->length-40));
    if(dpi_packet_checksums(g->data,g->length))return -1;
    for(unsigned i=1;i<repeats;++i){
        struct dpi_generated *copy=&batch->packets[first+i];
        copy->length=g->length;memcpy(copy->data,g->data,g->length);
    }
    batch->count+=repeats;
    return 1;
}
static int discovery_fake(const uint8_t *b,size_t n,const struct dpi_recipe *r,struct dpi_batch *batch) {
    struct pkt p;if(pkt_parse(b,n,&p)||p.proto!=17||!dpi_backend_supported(r,17))return 0;
    struct dpi_udp_message message;if(dpi_udp_message(p.pl,p.pl_len,&message)!=1||!message.request)return 0;
    const struct dpi_modification *m=r->mods;
    if(m->position==DPI_UDP_RAW_DBANK){
        if(message.kind!=DPI_UDP_DISCOVERY||!dpi_discord_udp_port(p.dport,true))return 0;
        return dpi_udp_raw_repeat(b,&p,dpi_dbank_seed,sizeof(dpi_dbank_seed),m->repeats,batch);
    }
    if(m->position==DPI_UDP_RAW_STUN){
        if(!dpi_discord_udp_port(p.dport,false))return 0;
        /* Не засчитывать ответ на raw fake как ответ на настоящий запрос. */
        if(message.kind==DPI_UDP_STUN&&!memcmp(message.transaction,dpi_stun_seed+8,12))return 0;
        return dpi_udp_raw_repeat(b,&p,dpi_stun_seed,sizeof(dpi_stun_seed),m->repeats,batch);
    }
    size_t prefix=(size_t)(p.pl-b);if(prefix<8||sizeof(dpi_stun_seed)>DPI_BACKEND_PACKET-prefix)return 0;
    for(unsigned i=0;i<r->mods[0].repeats;++i){struct dpi_generated *g=&batch->packets[batch->count];
        g->length=prefix+sizeof(dpi_stun_seed);memcpy(g->data,b,prefix);memcpy(g->data+prefix,dpi_stun_seed,sizeof(dpi_stun_seed));
        uint8_t *tid=g->data+prefix+8;
        if(getrandom(tid,12,GRND_NONBLOCK)!=12){for(unsigned j=0;j<12;++j)tid[j]^=(uint8_t)(p.sport+i+j+1);}
        if(message.transaction_length==12&&!memcmp(tid,message.transaction,12))tid[0]^=1;
        put16(g->data+prefix-4,(unsigned)(8+sizeof(dpi_stun_seed)));
        if(p.family==4)put16(g->data+2,(unsigned)g->length);else put16(g->data+4,(unsigned)(g->length-40));
        if(dpi_packet_checksums(g->data,g->length))return -1;
        ++batch->count;
    }
    return 1;
}
int dpi_backend_build(const uint8_t *b,size_t n,const struct dpi_recipe *r,struct dpi_batch *batch) {
    batch->count=0;batch->drop_original=false;
    if(r->count==1&&(r->mods[0].kind==DPI_MOD_FAKE_STUN||
       (r->mods[0].kind==DPI_MOD_FAKE_QUIC&&r->mods[0].position==DPI_UDP_RAW_DBANK)))return discovery_fake(b,n,r,batch);
    struct pkt p;if(pkt_parse(b,n,&p)||p.proto!=6||p.kind!=PL_TLS_CH||!p.pl_len)return 0;
    if(!dpi_backend_supported(r,p.proto))return -1;
    if(!dpi_backend_client_supported(r,&p))return 0;
    if(n>DPI_BACKEND_PACKET||(p.tcp_flags&(PKT_F_SYN|PKT_F_FIN|PKT_F_RST|0x20)))return 0;
    if(r->count==1&&r->mods[0].kind==DPI_MOD_IPFRAG){
        if(p.family!=4||(b[0]&15)!=5||n<=44)return 0;
        uint8_t whole[DPI_BACKEND_PACKET];memcpy(whole,b,n);if(dpi_packet_checksums(whole,n))return 0;
        static uint16_t serial;uint16_t id=(uint16_t)(++serial^p.sport^(uint16_t)p.seq);if(!id)id=1;
        size_t transport=n-20;
        for(size_t offset=0;offset<transport;){size_t bytes=offset?1376:24;if(bytes>transport-offset)bytes=transport-offset;
            if(batch->count==DPI_BACKEND_BATCH)return -1;
            struct dpi_generated *g=&batch->packets[batch->count++];g->length=20+bytes;
            memcpy(g->data,whole,20);memcpy(g->data+20,whole+20+offset,bytes);put16(g->data+2,(uint16_t)g->length);put16(g->data+4,id);
            put16(g->data+6,(uint16_t)((offset/8)|(offset+bytes<transport?0x2000:0)));g->data[10]=g->data[11]=0;
            put16(g->data+10,finish(sum(g->data,20,0)));offset+=bytes;
        }
        batch->drop_original=true;return 1;
    }
    if(dpi_recipe_extended(r)&&(p.pl_len<5||5u+be16(p.pl+3)>p.pl_len))return 0;
    size_t host,len,extension;if(pkt_tls_sni_span(&p,&host,&len,&extension)||!len)return 0;
    if(r->count==1&&r->mods[0].kind==DPI_MOD_HOSTFAKE)return hostfake(b,&p,r,host,len,batch);
    size_t prefix=(size_t)(p.pl-b),l4=p.family==4?(size_t)(b[0]&15)*4:40;
    if(p.family==6){uint8_t next=b[6];while(next!=6){size_t step=next==51?((size_t)b[l4+1]+2)*4:((size_t)b[l4+1]+1)*8;next=b[l4];l4+=step;}}
    for(unsigned i=0;i<r->count;++i){
        const struct dpi_modification *m=&r->mods[i];
        if(m->kind==DPI_MOD_FAKE_TLS){
            const uint8_t *source=b;struct pkt fake_source=p;uint8_t template_frame[DPI_BACKEND_PACKET];
            if(m->position){
                if(sizeof(dpi_tls_seed)>DPI_BACKEND_PACKET-prefix)return 0;
                memcpy(template_frame,b,prefix);memcpy(template_frame+prefix,dpi_tls_seed,sizeof(dpi_tls_seed));
                source=template_frame;fake_source.pl=template_frame+prefix;fake_source.pl_len=sizeof(dpi_tls_seed);
            }
            size_t extra=(m->fooling&DPI_FOOL_MD5)?20:0;
            /* Refuse headers with existing MD5: a distinct fake option is needed. */
            _Alignas(8) uint8_t header[60];size_t hn=prefix-l4;memcpy(header,b+l4,hn);
            if(extra&&dpi_zapret_tcp_find_option((struct tcphdr *)header,19))return 0;
            for(unsigned j=0;j<m->repeats;++j){
                if(batch->count>=DPI_BACKEND_BATCH)return -1;
                /* Кадр собирается сразу в слот пачки: копия 4 КБ нужна только
                 * для кадра длиннее 1400, который режется на куски. */
                struct dpi_generated *g=&batch->packets[batch->count];
                uint32_t delta=(m->fooling&DPI_FOOL_BADSEQ)?(uint32_t)-10000:0;
                if(reconstruct(g,source,&fake_source,0,fake_source.pl_len,extra,delta))return 0;
                if(extra){
                    /* Replace EOL/padding if present; putting MD5 after EOL makes it invisible. */
                    size_t insert=20;
                    while(insert<hn){uint8_t kind=header[insert];if(!kind)break;if(kind==1){++insert;continue;}
                        if(insert+2>hn||header[insert+1]<2||header[insert+1]>hn-insert)return 0;
                        insert+=header[insert+1];}
                    memmove(g->data+l4+insert+20,g->data+l4+insert,hn-insert);
                    uint8_t *option=g->data+l4+insert;option[0]=19;option[1]=18;memset(option+2,0x42,16);option[18]=option[19]=1;
                }
                if(m->fooling&DPI_FOOL_TS){
                    uint8_t *option=dpi_zapret_tcp_find_option((struct tcphdr *)(g->data+l4),8);
                    if(!option||option[1]!=10)return 0;
                    uint32_t ts=((uint32_t)option[2]<<24)|((uint32_t)option[3]<<16)|((uint32_t)option[4]<<8)|option[5];put32(option+2,ts-10000);
                }
                /* Clone the captured CH, preserve its framing, change only SNI characters. */
                if(!m->position)fake_host(g->data+prefix+extra+host,len);
                if(m->fooling&(DPI_FOOL_TTL4|DPI_FOOL_TTL6|DPI_FOOL_TTL8))g->data[p.family==4?8:7]=(m->fooling&DPI_FOOL_TTL4)?4:(m->fooling&DPI_FOOL_TTL6)?6:8;
                if(dpi_packet_checksums(g->data,g->length))return -1;
                if(m->fooling&DPI_FOOL_BADSUM)g->data[l4+16]^=0x80;
                if(g->length<=1400)++batch->count;
                else {struct dpi_generated whole;whole.length=g->length;memcpy(whole.data,g->data,g->length);g=&whole;
                    struct pkt fake;if(pkt_parse(g->data,g->length,&fake))return -1;
                    size_t header=(size_t)(fake.pl-g->data),capacity=1400-header;
                    for(size_t offset=0;offset<fake.pl_len;){size_t bytes=fake.pl_len-offset;if(bytes>capacity)bytes=capacity;
                        if(batch->count==DPI_BACKEND_BATCH)return -1;
                        struct dpi_generated *out=&batch->packets[batch->count++];
                        if(reconstruct(out,g->data,&fake,offset,bytes,0,0))return -1;
                        if(m->fooling&DPI_FOOL_BADSUM)out->data[l4+16]^=0x80;
                        offset+=bytes;
                    }
                }
            }
        } else if(m->kind==DPI_MOD_HOSTFAKE){
            struct dpi_recipe one={.id=r->id,.count=1,.mods={*m}};
            int result=hostfake(b,&p,&one,host,len,batch);if(result<=0)return result;
        } else {
            /* Маркеры считаются от начала полного ClientHello. */
            size_t end=host+len,start=host,last_dot=end;
            for(size_t k=host;k<end;++k)if(p.pl[k]=='.')last_dot=k;
            if(last_dot<end){start=host;for(size_t k=host;k<last_dot;++k)if(p.pl[k]=='.')start=k+1;end=last_dot;}
            size_t mid=start+(end-start)/2;
            size_t cut;
            switch(m->position){
            case DPI_POS_STUN_1:case DPI_POS_GOOGLE_1:cut=1;break;
            case DPI_POS_GOOGLE_2:cut=2;break;
            case DPI_POS_SNIEXT:case DPI_POS_SNIEXT_OV1:cut=extension+1;break;
            default:cut=mid;break;
            }
            if(!cut||cut>=p.pl_len)return 0;
            size_t offsets[5]={0},cuts[]={1,cut,host+len-1};unsigned parts=1;
            unsigned markers=m->position==DPI_POS_ENDHOST?3:2;
            if(m->position==DPI_POS_GOOGLE_2){cuts[0]=2;markers=1;}
            for(unsigned k=0;k<markers;++k)
                if(cuts[k]>offsets[parts-1]&&cuts[k]<p.pl_len)offsets[parts++]=cuts[k];
            offsets[parts]=p.pl_len;
            if(batch->count+parts>DPI_BACKEND_BATCH)return -1;
            for(unsigned j=0;j<parts;++j){unsigned piece=m->kind==DPI_MOD_DISORDER?parts-1-j:j;
                size_t off=offsets[piece],bytes=offsets[piece+1]-off;
                if(prefix+(off==0?m->overlap:0)>=1400)return 0;
                size_t capacity=1400-prefix-(off==0?m->overlap:0);
                while(bytes){size_t amount=bytes<capacity?bytes:capacity;
                    if(batch->count==DPI_BACKEND_BATCH||original_piece(&batch->packets[batch->count],b,&p,off,amount,m->overlap,m->position))return 0;
                    ++batch->count;off+=amount;bytes-=amount;
                }
            }
            batch->drop_original=true;
        }
    }
    return batch->count ? 1 : 0;
}
int dpi_backend_record(const uint8_t *b,size_t n,const struct dpi_recipe *r,const uint8_t *record,size_t record_length,uint32_t sequence,struct dpi_batch *batch) {
    struct pkt p;if(!record||pkt_parse(b,n,&p)||p.proto!=6||!dpi_backend_client_supported(r,&p))return 0;
    size_t prefix=(size_t)(p.pl-b),l4=p.family==4?(b[0]&15u)*4:40;
    if(p.family==6){uint8_t next=b[6];while(next!=6){size_t step=next==51?((size_t)b[l4+1]+2)*4:((size_t)b[l4+1]+1)*8;next=b[l4];l4+=step;}}
    if(record_length>DPI_BACKEND_PACKET-prefix)return 0;
    uint8_t frame[DPI_BACKEND_PACKET];memcpy(frame,b,prefix);memcpy(frame+prefix,record,record_length);put32(frame+l4+4,sequence);
    if(p.family==4)put16(frame+2,(uint16_t)(prefix+record_length));else put16(frame+4,(uint16_t)(prefix+record_length-40));
    if(dpi_packet_checksums(frame,prefix+record_length))return 0;
    return dpi_backend_build(frame,prefix+record_length,r,batch);
}
int dpi_backend_hello(const uint8_t *b,size_t n,const struct dpi_recipe *r,const uint8_t *record,size_t record_length,uint32_t sequence,size_t cut,size_t extension_cut,struct dpi_batch *batch) {
    /* Если части не удержаны, нельзя задним числом применить новый рецепт. */
    if(!record||!record_length||dpi_recipe_extended(r)||!dpi_backend_supported(r,6))return 0;
    struct pkt p;if(pkt_parse(b,n,&p)||p.proto!=6||!dpi_backend_client_supported(r,&p)||(p.tcp_flags&(PKT_F_SYN|PKT_F_FIN|PKT_F_RST|0x20)))return 0;
    if(r->count==1&&r->mods[0].kind==DPI_MOD_HOSTFAKE){
        size_t prefix=(size_t)(p.pl-b),l4=p.family==4?(b[0]&15u)*4:40;
        if(p.family==6){uint8_t next=b[6];while(next!=6){size_t step=next==51?((size_t)b[l4+1]+2)*4:((size_t)b[l4+1]+1)*8;next=b[l4];l4+=step;}}
        if(record_length>DPI_BACKEND_PACKET-prefix)return 0;
        uint8_t frame[DPI_BACKEND_PACKET];memcpy(frame,b,prefix);memcpy(frame+prefix,record,record_length);put32(frame+l4+4,sequence);
        if(p.family==4)put16(frame+2,(uint16_t)(prefix+record_length));else put16(frame+4,(uint16_t)(prefix+record_length-40));
        if(dpi_packet_checksums(frame,prefix+record_length))return 0;
        int result=dpi_backend_build(frame,prefix+record_length,r,batch);batch->drop_original=false;return result;
    }
    struct dpi_recipe fake=*r;fake.count=0;const struct dpi_modification *original=NULL;
    for(unsigned i=0;i<r->count;++i){if(r->mods[i].kind==DPI_MOD_FAKE_TLS)fake.mods[fake.count++]=r->mods[i];else original=&r->mods[i];}
    if(!fake.count)return dpi_backend_cut(b,n,r,cut,extension_cut,batch);
    if(original){if(original->position)cut=extension_cut;if(!cut||cut>=p.pl_len)return 0;}
    size_t prefix=(size_t)(p.pl-b),l4;
    /* Derive TCP offset through the validated extension chain for IPv6. */
    if(p.family==4)l4=(b[0]&15u)*4;
    else {l4=40;uint8_t next=b[6];while(next!=6){size_t step=next==51?((size_t)b[l4+1]+2)*4:((size_t)b[l4+1]+1)*8;next=b[l4];l4+=step;}}
    if(record_length>DPI_BACKEND_PACKET-prefix)return 0;
    uint8_t frame[DPI_BACKEND_PACKET];memcpy(frame,b,prefix);memcpy(frame+prefix,record,record_length);
    put32(frame+l4+4,sequence);
    if(p.family==4)put16(frame+2,(uint16_t)(prefix+record_length));else put16(frame+4,(uint16_t)(prefix+record_length-40));
    if(dpi_packet_checksums(frame,prefix+record_length))return 0;
    int result=dpi_backend_build(frame,prefix+record_length,&fake,batch);if(result<=0)return result;
    if(original){if(batch->count+2>DPI_BACKEND_BATCH)return -1;
        size_t offsets[2]={0,cut},sizes[2]={cut,p.pl_len-cut};
        for(unsigned j=0;j<2;++j){unsigned k=original->kind==DPI_MOD_DISORDER?1-j:j;
            if(original_piece(&batch->packets[batch->count+j],b,&p,offsets[k],sizes[k],original->overlap,original->position))return 0;}
        batch->count+=2;batch->drop_original=true;
    }
    return 1;
}
static int raw_socket(int family,uint32_t mark,const char *interface) {
    int fd=socket(family,SOCK_RAW|SOCK_CLOEXEC,IPPROTO_RAW);if(fd<0)return -1;
    int one=1;
    if(setsockopt(fd,SOL_SOCKET,SO_MARK,&mark,sizeof(mark)) ||
       setsockopt(fd,family==AF_INET?IPPROTO_IP:IPPROTO_IPV6,family==AF_INET?IP_HDRINCL:IPV6_HDRINCL,&one,sizeof(one)) ||
       (interface && *interface && setsockopt(fd,SOL_SOCKET,SO_BINDTODEVICE,interface,(socklen_t)strlen(interface)+1))) {
        int saved=errno;close(fd);errno=saved;return -1;}
    return fd;
}
int dpi_raw_open(struct dpi_raw *raw,uint32_t mark,const char *interface) {
    raw->ipv4=raw->ipv6=-1;raw->skip_mark=mark;raw->mark=mark;raw->mark_known=true;if(!mark){errno=EINVAL;return -1;}
    raw->ipv4=raw_socket(AF_INET,mark,interface);if(raw->ipv4<0)return -1;
    raw->ipv6=raw_socket(AF_INET6,mark,interface);
    if(raw->ipv6<0&&errno!=EAFNOSUPPORT){int saved=errno;dpi_raw_close(raw);errno=saved;return -1;}return 0;
}
void dpi_raw_close(struct dpi_raw *raw) {if(raw->ipv4>=0)close(raw->ipv4);if(raw->ipv6>=0)close(raw->ipv6);raw->ipv4=raw->ipv6=-1;}
int dpi_raw_send_client(struct dpi_raw *raw,const struct dpi_batch *batch) {
    if(batch->count!=1||batch->packets[0].length<20){errno=EINVAL;return -1;}
    unsigned family=batch->packets[0].data[0]>>4;
    if(family!=4&&family!=6){errno=EINVAL;return -1;}
    int *fd=family==4?&raw->ipv4:&raw->ipv6;
    char binding[64]={0};socklen_t length=sizeof(binding);
    if(*fd<0||getsockopt(*fd,SOL_SOCKET,SO_BINDTODEVICE,binding,&length))return -1;
    if(binding[0]&&setsockopt(*fd,SOL_SOCKET,SO_BINDTODEVICE,"",0))return -1;
    /* The dispatcher is single-threaded: no WAN send can interleave here. */
    int result=dpi_raw_send(raw,batch,0),saved=errno;
    if(binding[0]&&setsockopt(*fd,SOL_SOCKET,SO_BINDTODEVICE,binding,length)){
        saved=errno;close(*fd);*fd=-1;result=-1;
    }
    errno=saved;return result;
}
int dpi_raw_send(struct dpi_raw *raw,const struct dpi_batch *batch,uint32_t packet_mark) {
    uint32_t mark=raw->skip_mark|packet_mark;
    /* Метка пакета почти всегда одна и та же: сокеты перенастраиваются только
     * при её смене, а не двумя setsockopt на каждую отправку. */
    if(!raw->mark_known||raw->mark!=mark){
        raw->mark_known=false;
        if(setsockopt(raw->ipv4,SOL_SOCKET,SO_MARK,&mark,sizeof(mark)) ||
           (raw->ipv6>=0&&setsockopt(raw->ipv6,SOL_SOCKET,SO_MARK,&mark,sizeof(mark))))return -1;
        raw->mark=mark;raw->mark_known=true;
    }
    if(batch->count>DPI_BACKEND_BATCH){errno=EINVAL;return -1;}
    for(unsigned i=0;i<batch->count;++i){const struct dpi_generated *g=&batch->packets[i];
        if(g->length<20||g->length>DPI_BACKEND_PACKET){errno=EINVAL;return -1;}
        ssize_t sent;
        if((g->data[0]>>4)==4){if(raw->ipv4<0){errno=EAFNOSUPPORT;return -1;}struct sockaddr_in dst={.sin_family=AF_INET};memcpy(&dst.sin_addr,g->data+16,4);
            sent=sendto(raw->ipv4,g->data,g->length,MSG_DONTWAIT,(struct sockaddr *)&dst,sizeof(dst));}
        else {if((g->data[0]>>4)!=6||g->length<40||raw->ipv6<0){errno=EAFNOSUPPORT;return -1;}struct sockaddr_in6 dst={.sin6_family=AF_INET6};memcpy(&dst.sin6_addr,g->data+24,16);
            sent=sendto(raw->ipv6,g->data,g->length,MSG_DONTWAIT,(struct sockaddr *)&dst,sizeof(dst));}
        if(sent!=(ssize_t)g->length)return -1;
    }
    return 0;
}
