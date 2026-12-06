#include "hello.h"
#include <string.h>
bool dpi_hello_feed(struct dpi_hellos *hs,uint64_t id,const struct pkt *p,uint64_t now,struct dpi_hello_name *name) {
    memset(name,0,sizeof(*name));
    if(p->proto!=6)return false;
    struct dpi_hello_slot *s=NULL,*old=&hs->slots[0];
    for(unsigned i=0;i<DPI_HELLO_SLOTS;++i){struct dpi_hello_slot *t=&hs->slots[i];
        if(t->used&&(now<t->updated||now-t->updated>2000))t->used=false;
        if(t->used&&t->id==id)s=t;
        if(!t->used||(old->used&&t->updated<old->updated))old=t;
    }
    if(p->tcp_flags&(PKT_F_SYN|PKT_F_FIN|PKT_F_RST)){if(s)s->used=false;return false;}
    if(!p->pl_len)return false;
    if(!s){if(p->kind!=PL_TLS_CH)return false;s=old;memset(s,0,sizeof(*s));s->used=true;s->id=id;s->seq=p->seq;}
    size_t off=(uint32_t)(p->seq-s->seq);
    /* A segment starting inside this record is not a new ClientHello,
     * even if its payload happens to start with a TLS-looking header. */
    if(s->length>=5){size_t record=5u+((size_t)s->bytes[3]<<8|s->bytes[4]);
        name->continuation=off>0&&off<record;
        if(record<=s->length&&off>=record)return false;}
    if(off>s->length)return false;
    if(p->pl_len>DPI_HELLO_BYTES-off){s->used=false;return false;}
    size_t overlap=s->length-off;if(overlap>p->pl_len)overlap=p->pl_len;
    if(memcmp(s->bytes+off,p->pl,overlap)){s->used=false;return false;}
    if(p->pl_len>overlap)memcpy(s->bytes+off+overlap,p->pl+overlap,p->pl_len-overlap);
    if(off+p->pl_len>s->length)s->length=off+p->pl_len;
    s->updated=now;
    struct pkt full=*p;full.kind=PL_TLS_CH;full.pl=s->bytes;full.pl_len=s->length;
    size_t host,len,extension;
    if(!pkt_sni(&full,name->host,sizeof(name->host))||pkt_tls_sni_span(&full,&host,&len,&extension))return false;
    size_t record_length=5u+((size_t)s->bytes[3]<<8|s->bytes[4]);
    if(record_length<=s->length){name->record=s->bytes;name->record_length=record_length;name->sequence=s->seq;}
    size_t start=host,end=host+len,last_dot=end;
    for(size_t k=host;k<end;++k)if(s->bytes[k]=='.')last_dot=k;
    if(last_dot<end){for(size_t k=host;k<last_dot;++k)if(s->bytes[k]=='.')start=k+1;end=last_dot;}
    size_t cut=start+(end-start)/2;
    if(cut>off&&cut<off+p->pl_len)name->cut=cut-off;
    if(extension+1>off&&extension+1<off+p->pl_len)name->extension_cut=extension+1-off;
    return true;
}
