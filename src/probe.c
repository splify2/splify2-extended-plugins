#define _GNU_SOURCE
#include "probe.h"
#include "detector.h"
#include <inttypes.h>
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <openssl/err.h>
#include <openssl/rand.h>
#if OPENSSL_VERSION_NUMBER >= 0x30200000L && !defined(OPENSSL_NO_QUIC)
#include <openssl/quic.h>
#define RECHECK_QUIC_CLIENT 1
#else
#define RECHECK_QUIC_CLIENT 0
#endif
#if defined(RECHECK_REQUIRE_QUIC_CLIENT) && !RECHECK_QUIC_CLIENT
#error "This recheck package requires OpenSSL QUIC client support (3.2+)"
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <unistd.h>
void dpi_probe_cancel(struct dpi_probes *ps,unsigned i) {
    struct dpi_probe *p=&ps->legs[i];
    for(unsigned j=0;j<3;++j)if(p->remote[j])SSL_free(p->remote[j]);
    if(p->stream)SSL_free(p->stream);
    if(p->control)SSL_free(p->control);
    if(p->tls)SSL_free(p->tls);
    if(p->fd>=0)close(p->fd);
    memset(p,0,sizeof(*p));p->fd=-1;
}
int dpi_probes_init(struct dpi_probes *ps,const char *ca) {
    memset(ps,0,sizeof(*ps));for(unsigned i=0;i<DPI_MAX_LEGS;++i)ps->legs[i].fd=-1;
    ps->tls=SSL_CTX_new(TLS_client_method());if(!ps->tls)return -1;
    SSL_CTX_set_verify(ps->tls,SSL_VERIFY_PEER,NULL);
    SSL_CTX_set_min_proto_version(ps->tls,TLS1_2_VERSION);
    SSL_CTX_set_options(ps->tls,SSL_OP_NO_COMPRESSION);
    const unsigned char alpn[]={8,'h','t','t','p','/','1','.','1'};
    if(SSL_CTX_set_alpn_protos(ps->tls,alpn,sizeof(alpn))){dpi_probes_close(ps);return -1;}
    if((ca ? SSL_CTX_load_verify_locations(ps->tls,ca,NULL) : SSL_CTX_set_default_verify_paths(ps->tls))!=1){dpi_probes_close(ps);return -1;}
#if RECHECK_QUIC_CLIENT
    ps->quic=SSL_CTX_new(OSSL_QUIC_client_method());if(!ps->quic){dpi_probes_close(ps);return -1;}
    SSL_CTX_set_verify(ps->quic,SSL_VERIFY_PEER,NULL);
    const unsigned char h3[]={2,'h','3'};
    if(SSL_CTX_set_alpn_protos(ps->quic,h3,sizeof(h3))||
       (ca?SSL_CTX_load_verify_locations(ps->quic,ca,NULL):SSL_CTX_set_default_verify_paths(ps->quic))!=1){dpi_probes_close(ps);return -1;}
#endif
    return 0;
}
void dpi_probes_close(struct dpi_probes *ps) {for(unsigned i=0;i<DPI_MAX_LEGS;++i)dpi_probe_cancel(ps,i);if(ps->tls)SSL_CTX_free(ps->tls);if(ps->quic)SSL_CTX_free(ps->quic);ps->tls=ps->quic=NULL;}
static bool hostname(const char *s,size_t n) {
    if(!memchr(s,0,n)||!*s)return false;
    for(size_t i=0;s[i];++i)if(!((s[i]>='a'&&s[i]<='z')||(s[i]>='0'&&s[i]<='9')||s[i]=='.'||s[i]=='-'))return false;
    return true;
}
int dpi_probe_resource_add(struct dpi_probes *ps,const char *url){
    if(ps->resource_count==4||strlen(url)>525||strncmp(url,"https://",8))return -1;
    const char *authority=url+8,*path=strchr(authority,'/');
    if(!path||path==authority||strlen(path)>=sizeof(ps->resources[0].path))return -1;
    for(const char *c=path;*c;++c)if((unsigned char)*c<=32||(unsigned char)*c>=127||*c=='#'||*c=='?')return -1;
    const char *colon=memchr(authority,':',(size_t)(path-authority));
    size_t length=(size_t)((colon?colon:path)-authority);
    if(!length||length>=sizeof(ps->resources[0].host))return -1;
    struct dpi_probe_resource resource={.port=443};
    for(size_t i=0;i<length;++i){unsigned char c=(unsigned char)authority[i];
        if(c>='A'&&c<='Z')c=(unsigned char)(c-'A'+'a');
        if(!((c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='.'||c=='-'))return -1;
        resource.host[i]=(char)c;
    }
    if(colon){unsigned port=0;if(colon+1==path||path-colon-1>5)return -1;
        for(const char *c=colon+1;c<path;++c){if(*c<'0'||*c>'9'||port>6553)return -1;port=port*10+(unsigned)(*c-'0');}
        if(!port||port>65535)return -1;
        resource.port=(uint16_t)port;
    }
    if(!strncmp(path,"/videoplayback",14))return -1; /* CDN передаёт подпись и в сегментах пути. */
    strcpy(resource.path,path);
    for(unsigned i=0;i<ps->resource_count;++i)if(ps->resources[i].port==resource.port&&!strcmp(ps->resources[i].host,resource.host))return -1;
    ps->resources[ps->resource_count++]=resource;return 0;
}
static const char *resource_path(const struct dpi_probes *ps,const struct dpi_target *t){
    if(t->proto==6||(t->proto==17&&(t->variant==1||t->variant==2)))for(unsigned i=0;i<ps->resource_count;++i){const struct dpi_probe_resource *r=&ps->resources[i];
        if(r->port==t->port&&!strcmp(r->host,t->host))return r->path;}
    return NULL;
}
bool dpi_probe_resource_known(const struct dpi_probes *ps,const struct dpi_target *t){return resource_path(ps,t)!=NULL;}
const char *dpi_probe_path(const struct dpi_probes *ps,const struct dpi_target *t){
    const char *path=resource_path(ps,t);
    if(path)return path;
    size_t n=strlen(t->host);
    const char media[]="googlevideo.com";size_t len=sizeof(media)-1;
    if(n&&t->host[n-1]=='.')--n;
    if(n>=len&&(n==len||t->host[n-len-1]=='.')&&!strncasecmp(t->host+n-len,media,len))return NULL;
    return "/";
}
int dpi_probe_start(struct dpi_probes *ps,const struct dpi_leg *leg,const char *interface,uint32_t mark) {
    bool stun=leg->target.proto==17&&leg->target.variant==3;
    if((leg->target.proto!=6&&(leg->target.proto!=17||(!stun&&(leg->target.variant!=1||!ps->quic))))||
       (!stun&&!hostname(leg->target.host,sizeof(leg->target.host)))||!leg->target.port)return -1;
    unsigned i;for(i=0;i<DPI_MAX_LEGS&&ps->legs[i].stage!=DPI_PROBE_UNUSED;++i){}if(i==DPI_MAX_LEGS){errno=EBUSY;return -1;}
    struct dpi_probe *p=&ps->legs[i];p->leg=*leg;
    int family=leg->target.family==4?AF_INET:leg->target.family==6?AF_INET6:0;
    if(!family){errno=EINVAL;return -1;}
    p->fd=socket(family,(leg->target.proto==17?SOCK_DGRAM:SOCK_STREAM)|SOCK_NONBLOCK|SOCK_CLOEXEC,0);if(p->fd<0)return -1;
    if((mark && setsockopt(p->fd,SOL_SOCKET,SO_MARK,&mark,sizeof(mark))) ||
       (interface&&*interface&&setsockopt(p->fd,SOL_SOCKET,SO_BINDTODEVICE,interface,(socklen_t)strlen(interface)+1)))goto fail;
    if(ps->sample){int bulk=1,window=32768;
        (void)setsockopt(p->fd,SOL_SOCKET,SO_PRIORITY,&bulk,sizeof(bulk));
        (void)setsockopt(p->fd,SOL_SOCKET,SO_RCVBUF,&window,sizeof(window));}
    int status;
    if(family==AF_INET){struct sockaddr_in dst={.sin_family=AF_INET,.sin_port=htons(leg->target.port)};memcpy(&dst.sin_addr,leg->target.address,4);
        status=connect(p->fd,(struct sockaddr *)&dst,sizeof(dst));}
    else {struct sockaddr_in6 dst={.sin6_family=AF_INET6,.sin6_port=htons(leg->target.port)};memcpy(&dst.sin6_addr,leg->target.address,16);
        status=connect(p->fd,(struct sockaddr *)&dst,sizeof(dst));}
    if(status && errno!=EINPROGRESS)goto fail;
    struct sockaddr_storage local={0};socklen_t len=sizeof(local);
    if(getsockname(p->fd,(struct sockaddr *)&local,&len)||local.ss_family!=family||
       len<(family==AF_INET?sizeof(struct sockaddr_in):sizeof(struct sockaddr_in6)))goto fail;
    if(family==AF_INET){const struct sockaddr_in *a=(const struct sockaddr_in *)&local;p->local_port=ntohs(a->sin_port);memcpy(p->local_address,&a->sin_addr,4);}
    else {const struct sockaddr_in6 *a=(const struct sockaddr_in6 *)&local;p->local_port=ntohs(a->sin6_port);memcpy(p->local_address,&a->sin6_addr,16);}
    if(stun){memset(p->request,0,20);p->request[1]=1;memcpy(p->request+4,"\x21\x12\xa4\x42",4);
        if(RAND_bytes((unsigned char *)p->request+8,12)!=1)goto fail;
        p->request_length=20;p->stage=DPI_PROBE_STUN;p->events=POLLOUT;return (int)i;}
    p->tls=SSL_new(leg->target.proto==17?ps->quic:ps->tls);if(!p->tls)goto fail;
    if(leg->target.proto==17){
#if RECHECK_QUIC_CLIENT
        BIO *bio=BIO_new_dgram(p->fd,BIO_NOCLOSE);BIO_ADDR *peer=BIO_ADDR_new();
        if(!bio||!peer){BIO_free(bio);BIO_ADDR_free(peer);goto fail;}
        SSL_set_bio(p->tls,bio,bio);
        int configured=BIO_ADDR_rawmake(peer,family,leg->target.address,family==AF_INET?4:16,htons(leg->target.port))&&
            SSL_set1_initial_peer_addr(p->tls,peer)&&SSL_set_blocking_mode(p->tls,0)&&
            SSL_set_default_stream_mode(p->tls,SSL_DEFAULT_STREAM_MODE_NONE)&&
            SSL_set_incoming_stream_policy(p->tls,SSL_INCOMING_STREAM_POLICY_ACCEPT,0);
        BIO_ADDR_free(peer);if(!configured)goto fail;
#else
        goto fail;
#endif
    }else if(SSL_set_fd(p->tls,p->fd)!=1)goto fail;
    if(SSL_set_tlsext_host_name(p->tls,leg->target.host)!=1||SSL_set1_host(p->tls,leg->target.host)!=1)goto fail;
    const char *path=leg->volume?resource_path(ps,&leg->target):(ps->sample?"/":dpi_probe_path(ps,&leg->target));
    if(leg->volume&&(!path||leg->target.proto!=6))goto fail;
    if(path&&leg->target.proto==17){
        p->request_length=dpi_h3_request(leg->target.host,leg->target.port,path,(uint8_t *)p->request,sizeof(p->request));
        if(!p->request_length)goto fail;
    }else if(path){
        char authority[272];
        if(leg->target.port==443)snprintf(authority,sizeof(authority),"%s",leg->target.host);
        else snprintf(authority,sizeof(authority),"%s:%u",leg->target.host,leg->target.port);
        const char *range=ps->sample&&ps->sample_body_limit?"":"Range: bytes=0-65535\r\n";
        int n=snprintf(p->request,sizeof(p->request),"GET %s HTTP/1.1\r\nHost: %s\r\n%sAccept-Encoding: identity\r\nConnection: close\r\n\r\n",path,authority,range);
        if(n<0||(unsigned)n>=sizeof(p->request))goto fail;
        p->request_length=(size_t)n;
    }
    p->stage=DPI_PROBE_CONNECT;p->events=POLLOUT;return (int)i;
fail: {int saved=errno;dpi_probe_cancel(ps,i);errno=saved;return -1;}
}
static void complete(struct dpi_probes *ps,unsigned index,uint64_t now,dpi_probe_fn fn,void *ctx,bool success) {
    struct dpi_probe *p=&ps->legs[index];
    if(!success){unsigned long error=ERR_peek_last_error();const char *reason=ERR_reason_error_string(error);
        printf("event=probe-io stage=%u errno=%d openssl=%lu reason=%s headers=%zu pending=%d buffered=%d\n",p->stage,errno,error,reason?reason:"none",p->header_length,p->tls?SSL_pending(p->stream?p->stream:p->tls):0,p->tls?SSL_has_pending(p->stream?p->stream:p->tls):0);fflush(stdout);}
#if RECHECK_QUIC_CLIENT
    if(!success&&p->tls&&p->leg.target.proto==17){SSL_CONN_CLOSE_INFO close;
        if(SSL_get_conn_close_info(p->tls,&close,sizeof(close))==1){
            printf("event=quic-close error=%" PRIu64 " frame=%" PRIu64 " flags=%u\n",close.error_code,close.frame_type,close.flags);fflush(stdout);}}
#endif
    bool tls_ok=p->tls&&p->certificate_verified;
    bool http_ok=success&&tls_ok&&p->headers_done;
    bool volume_response=p->leg.volume&&tls_ok&&p->headers_done&&
        (p->status==200||p->status==206);
    bool volume_ok=volume_response&&success&&p->body_bytes>DPI_TCP_1620_MAX;
    bool volume_stalled=volume_response&&!success&&p->failure==DPI_PROBE_FAILURE_TIMEOUT&&
        p->body_bytes>=DPI_TCP_1620_MIN&&p->body_bytes<=DPI_TCP_1620_MAX&&
        (p->length_known?p->content_length>DPI_TCP_1620_MAX:
         p->chunked&&p->chunk_left>DPI_TCP_1620_MAX-p->body_bytes)&&
        now>=p->last_body_ms&&now-p->last_body_ms>=DPI_TCP_1620_IDLE_MS;
    enum dpi_probe_failure failure=success?DPI_PROBE_FAILURE_NONE:
        (p->failure?p->failure:DPI_PROBE_FAILURE_TRANSPORT);
    struct dpi_probe_result r={.handshake_only=tls_ok&&!p->status&&failure!=DPI_PROBE_FAILURE_APPLICATION,
        .status=p->status,.failure=failure,.modification_applied=p->modification_applied,
        .exchange_ok=http_ok||(success&&p->reply_correlated),.tls_exchange_ok=tls_ok,
        .certificate_ok=p->certificate_verified,.reply_correlated=p->reply_correlated,
        .body_complete=(http_ok&&!volume_ok&&!p->sample_prefix)||(success&&p->reply_correlated),
        .volume_ok=volume_ok,.volume_stalled=volume_stalled,.handshake_ms=p->handshake_ms,.unique_bytes=p->body_bytes};
    struct dpi_leg leg=p->leg;dpi_probe_cancel(ps,index);if(fn)fn(ctx,&leg,&r,true,now);
}
static bool ssl_retry(struct dpi_probe *p,int ret) {
    int e=SSL_get_error(p->tls,ret);
    if(e==SSL_ERROR_WANT_READ){p->events=POLLIN;return true;}
    if(e==SSL_ERROR_WANT_WRITE){p->events=POLLOUT;return true;}
    return false;
}
int dpi_probe_body(struct dpi_probe *p,const uint8_t *b,size_t n) {
    if(!p->chunked){if(n>UINT64_MAX-p->body_bytes)return -1;p->body_bytes+=n;return p->length_known&&p->body_bytes>p->content_length?-1:0;}
    for(size_t off=0;off<n;){
        if(p->chunk_done)return -1;
        if(p->chunk_state==1){size_t bytes=n-off;if(bytes>p->chunk_left)bytes=(size_t)p->chunk_left;
            if(bytes>UINT64_MAX-p->body_bytes)return -1;
            p->body_bytes+=bytes;p->chunk_left-=bytes;off+=bytes;if(!p->chunk_left)p->chunk_state=2;continue;}
        if(p->chunk_state==2){if(b[off++]!='\r')return -1;p->chunk_state=3;continue;}
        if(p->chunk_state==3){if(b[off++]!='\n')return -1;p->chunk_state=0;continue;}
        if(p->chunk_line_length==sizeof(p->chunk_line))return -1;
        unsigned char c=b[off++];p->chunk_line[p->chunk_line_length++]=(char)c;
        if(p->chunk_state==4&&++p->trailer_bytes>4096)return -1;
        if(c!='\n')continue;
        size_t len=p->chunk_line_length;
        if(len<2||p->chunk_line[len-2]!='\r')return -1;
        len-=2;
        if(p->chunk_state==4){
            if(!len)p->chunk_done=true;
            else if(!memchr(p->chunk_line,':',len))return -1;
        }else{
            uint64_t size=0;size_t i=0;
            for(;i<len;++i){unsigned char h=(unsigned char)p->chunk_line[i];unsigned digit;
                if(h>='0'&&h<='9')digit=h-'0';else if(h>='a'&&h<='f')digit=h-'a'+10;else if(h>='A'&&h<='F')digit=h-'A'+10;else break;
                if(size>(UINT64_MAX-digit)/16)return -1;
                size=size*16+digit;}
            if(!i||(i<len&&p->chunk_line[i]!=';'))return -1;
            for(;i<len;++i)if((unsigned char)p->chunk_line[i]<32||(unsigned char)p->chunk_line[i]>126)return -1;
            p->chunk_left=size;p->chunk_state=size?1:4;
        }
        p->chunk_line_length=0;
    }
    return 0;
}
static int parse_headers(struct dpi_probe *p) {
    p->header[p->header_length]=0;
    char *end=strstr(p->header,"\r\n\r\n");if(!end)return 0;
    if(end-p->header<12||(memcmp(p->header,"HTTP/1.1 ",9)&&memcmp(p->header,"HTTP/1.0 ",9))||
       p->header[9]<'1'||p->header[9]>'5'||p->header[10]<'0'||p->header[10]>'9'||
       p->header[11]<'0'||p->header[11]>'9'||(p->header[12]!=' '&&p->header[12]!='\r'))return -1;
    unsigned status=(unsigned)(p->header[9]-'0')*100+(unsigned)(p->header[10]-'0')*10+(unsigned)(p->header[11]-'0');
    if(status==101)return -1;
    p->status=status>=200?status:0;
    char *line=strstr(p->header,"\r\n");if(!line)return -1;line+=2;
    while(line<end){char *next=strstr(line,"\r\n");if(!next||next>end||!memchr(line,':',(size_t)(next-line)))return -1;
        if((size_t)(next-line)>=15&&!strncasecmp(line,"Content-Length:",15)){
            if(p->length_known)return -1;
            const char *q=line+15;while(q<next&&(*q==' '||*q=='\t'))++q;
            if(q==next)return -1;
            uint64_t length=0;
            while(q<next){if(*q<'0'||*q>'9'||length>(UINT64_MAX-(unsigned)(*q-'0'))/10)return -1;length=length*10+(unsigned)(*q++-'0');}
            p->content_length=length;p->length_known=true;
        }
        if((size_t)(next-line)>=18&&!strncasecmp(line,"Transfer-Encoding:",18)){
            const char *value=line+18;while(value<next&&(*value==' '||*value=='\t'))++value;
            const char *stop=next;while(stop>value&&(stop[-1]==' '||stop[-1]=='\t'))--stop;
            if(p->chunked||stop-value!=7||strncasecmp(value,"chunked",7))return -1;
            p->chunked=true;
        }
        line=next+2;
    }
    if(p->chunked&&p->length_known)return -1;
    if(status<200||status==204){
        if(p->chunked||p->length_known)return -1;
        if(status<200){p->header_length=0;return 0;}
        p->length_known=true; /* HTTP 204 has no message body. */
    }else if(status==304){
        /* Length, if present, describes the corresponding 200, not this body. */
        p->length_known=true;p->content_length=0;p->chunked=false;
    }
    p->headers_done=true;return 1;
}
#if RECHECK_QUIC_CLIENT
static void quic_interest(struct dpi_probe *p) {
    p->events=(short)((SSL_net_read_desired(p->tls)?POLLIN:0)|(SSL_net_write_desired(p->tls)?POLLOUT:0));
    if(!p->events)p->events=POLLIN;
}
static bool quic_retry(struct dpi_probe *p,SSL *stream,int result) {
    int error=SSL_get_error(stream,result);
    quic_interest(p);
    return error==SSL_ERROR_WANT_READ||error==SSL_ERROR_WANT_WRITE;
}
static void quic_step(struct dpi_probes *ps,unsigned index,uint64_t now,dpi_probe_fn fn,void *ctx) {
    struct dpi_probe *p=&ps->legs[index];
    if(SSL_handle_events(p->tls)!=1){complete(ps,index,now,fn,ctx,false);return;}
    if(p->stage==DPI_PROBE_CONNECT||p->stage==DPI_PROBE_TLS){p->stage=DPI_PROBE_TLS;
        int result=SSL_connect(p->tls);
        if(result!=1){if(quic_retry(p,p->tls,result))return;
            if(SSL_get_verify_result(p->tls)!=X509_V_OK)p->failure=DPI_PROBE_FAILURE_CERTIFICATE;
            complete(ps,index,now,fn,ctx,false);return;}
        const unsigned char *alpn;unsigned alpn_length;
        SSL_get0_alpn_selected(p->tls,&alpn,&alpn_length);
        if(SSL_get_verify_result(p->tls)!=X509_V_OK){p->failure=DPI_PROBE_FAILURE_CERTIFICATE;complete(ps,index,now,fn,ctx,false);return;}
        if(alpn_length!=2||memcmp(alpn,"h3",2)){p->failure=DPI_PROBE_FAILURE_APPLICATION;complete(ps,index,now,fn,ctx,false);return;}
        p->certificate_verified=true;p->handshake_ms=now;
        if(!p->request_length){complete(ps,index,now,fn,ctx,true);return;}
        p->control=SSL_new_stream(p->tls,SSL_STREAM_FLAG_UNI|SSL_STREAM_FLAG_NO_BLOCK);
        p->stream=SSL_new_stream(p->tls,SSL_STREAM_FLAG_NO_BLOCK);
        if(!p->control||!p->stream){p->failure=DPI_PROBE_FAILURE_APPLICATION;complete(ps,index,now,fn,ctx,false);return;}
        p->stage=DPI_PROBE_WRITE;
    }
    if(p->stage==DPI_PROBE_WRITE){
        /* HTTP/3 control stream: QPACK capacity/blocked streams both zero. */
        static const uint8_t settings[]={0,4,9,1,0,7,0,6,0x80,0,0x80,0};
        if(p->control_sent<sizeof(settings)){int result=SSL_write(p->control,settings+p->control_sent,(int)(sizeof(settings)-p->control_sent));
            if(result<=0){if(quic_retry(p,p->control,result))return;complete(ps,index,now,fn,ctx,false);return;}
            p->control_sent+=(size_t)result;if(p->control_sent<sizeof(settings)){quic_interest(p);return;}}
        if(p->request_sent<p->request_length){int result=SSL_write(p->stream,p->request+p->request_sent,(int)(p->request_length-p->request_sent));
            if(result<=0){if(quic_retry(p,p->stream,result))return;complete(ps,index,now,fn,ctx,false);return;}
            p->request_sent+=(size_t)result;if(p->request_sent<p->request_length){quic_interest(p);return;}}
        if(!p->request_fin){int result=SSL_stream_conclude(p->stream,0);
            if(result!=1){if(quic_retry(p,p->stream,result))return;complete(ps,index,now,fn,ctx,false);return;}p->request_fin=true;}
        p->stage=DPI_PROBE_READ;p->last_body_ms=now;
    }
    /* Servers may open control and QPACK streams. Bounded drain, never used
     * as application-body evidence. Dynamic table references are rejected. */
    for(unsigned i=0;i<3&&p->remote_count<3;++i){SSL *stream=SSL_accept_stream(p->tls,SSL_ACCEPT_STREAM_NO_BLOCK);if(!stream)break;
        p->remote[p->remote_count++]=stream;}
    uint8_t buffer[2048];
    for(unsigned i=0;i<p->remote_count;++i){int result=SSL_read(p->remote[i],buffer,sizeof(buffer));
        if(result<=0){int error=SSL_get_error(p->remote[i],result);
            if(error!=SSL_ERROR_WANT_READ&&error!=SSL_ERROR_WANT_WRITE&&error!=SSL_ERROR_ZERO_RETURN){complete(ps,index,now,fn,ctx,false);return;}}}
    for(unsigned operations=0;operations<8;++operations){
        size_t want=sizeof(buffer);
        if(ps->sample&&65536-p->body_bytes<want)want=(size_t)(65536-p->body_bytes);
        int result=SSL_read(p->stream,buffer,(int)want);
        if(result<=0){int error=SSL_get_error(p->stream,result);
            if(error==SSL_ERROR_WANT_READ||error==SSL_ERROR_WANT_WRITE){quic_interest(p);return;}
            bool finished=error==SSL_ERROR_ZERO_RETURN&&dpi_h3_finished(&p->h3);
            if(!finished&&error==SSL_ERROR_ZERO_RETURN&&p->h3.frames)p->failure=DPI_PROBE_FAILURE_APPLICATION;
            complete(ps,index,now,fn,ctx,finished);return;}
        if(ps->sample&&(p->sample_wire+=(unsigned)result)>98304){complete(ps,index,now,fn,ctx,false);return;}
        if(dpi_h3_feed(&p->h3,buffer,(size_t)result)){
            printf("event=h3-frame-reject phase=%u type=%" PRIu64 " headers=%zu frames=%u\n",p->h3.phase,p->h3.type,p->h3.header_length,p->h3.frames);fflush(stdout);p->failure=DPI_PROBE_FAILURE_APPLICATION;complete(ps,index,now,fn,ctx,false);return;}
        p->headers_done=p->h3.final_headers;p->status=p->headers_done?p->h3.status:0;
        if(p->h3.body_bytes>p->body_bytes)p->last_body_ms=now;
        p->body_bytes=p->h3.body_bytes;
        if(ps->sample&&p->headers_done&&p->body_bytes>=65536){
            p->sample_prefix=true;complete(ps,index,now,fn,ctx,true);return;
        }
    }
    quic_interest(p);
}
#endif
int dpi_probes_timeout(const struct dpi_probes *ps,int maximum) {
#if RECHECK_QUIC_CLIENT
    for(unsigned i=0;i<DPI_MAX_LEGS;++i){const struct dpi_probe *p=&ps->legs[i];
        if(p->stage!=DPI_PROBE_UNUSED&&p->leg.target.proto==17&&p->tls){struct timeval tv;int infinite;
            if(SSL_get_event_timeout(p->tls,&tv,&infinite)&&!infinite&&tv.tv_sec==0){int ms=(int)((tv.tv_usec+999)/1000);if(ms<maximum)maximum=ms;}}}
#else
    (void)ps;
#endif
    return maximum;
}
void dpi_probe_step(struct dpi_probes *ps,unsigned i,short revents,uint64_t now,dpi_probe_fn fn,void *ctx) {
    struct dpi_probe *p=&ps->legs[i];if(p->stage==DPI_PROBE_UNUSED)return;
    if(now>=p->leg.deadline_ms||(ps->sample&&
       (((p->stage==DPI_PROBE_CONNECT||p->stage==DPI_PROBE_TLS)&&p->leg.deadline_ms-now<=2000)||
        (p->stage==DPI_PROBE_READ&&now-p->last_body_ms>=3000)))){p->failure=DPI_PROBE_FAILURE_TIMEOUT;complete(ps,i,now,fn,ctx,false);return;}
    if(revents&(POLLNVAL|POLLERR)){complete(ps,i,now,fn,ctx,false);return;}
    if(p->stage==DPI_PROBE_STUN){
        if(!p->request_sent){ssize_t sent=send(p->fd,p->request,p->request_length,MSG_DONTWAIT);
            if(sent<0&&(errno==EAGAIN||errno==EWOULDBLOCK)){p->events=POLLOUT;return;}
            if(sent!=(ssize_t)p->request_length){complete(ps,i,now,fn,ctx,false);return;}p->request_sent=p->request_length;p->events=POLLIN;}
        for(unsigned packets=0;packets<4;++packets){uint8_t buffer[4096];ssize_t bytes=recv(p->fd,buffer,sizeof(buffer),MSG_DONTWAIT);
            if(bytes<0&&(errno==EAGAIN||errno==EWOULDBLOCK))return;
            if(bytes<=0){complete(ps,i,now,fn,ctx,false);return;}
            struct dpi_udp_message request,reply;
            if(dpi_udp_message((const uint8_t *)p->request,p->request_length,&request)!=1||dpi_udp_message(buffer,(size_t)bytes,&reply)!=1||!dpi_udp_correlate(&request,&reply))continue;
            if(!reply.success){p->failure=DPI_PROBE_FAILURE_APPLICATION;complete(ps,i,now,fn,ctx,false);return;}
            p->body_bytes=(uint64_t)bytes;p->reply_correlated=true;
            struct dpi_probe_result proof={.modification_applied=p->modification_applied,.exchange_ok=true,.reply_correlated=true,.unique_bytes=p->body_bytes};
            if(fn)fn(ctx,&p->leg,&proof,false,now);
            if(p->stage==DPI_PROBE_UNUSED)return;
            complete(ps,i,now,fn,ctx,true);return;
        }
        return;
    }
#if RECHECK_QUIC_CLIENT
    if(p->leg.target.proto==17){quic_step(ps,i,now,fn,ctx);return;}
#endif
    if(!(revents&(POLLIN|POLLOUT|POLLHUP))&&!SSL_has_pending(p->tls))return;
    const unsigned sample_cap=ps->sample_body_limit?ps->sample_body_limit:65536;
    /* At most eight operations per turn: no busy loop or starvation of NFQUEUE. */
    for(unsigned operations=0;operations<8;++operations){
        if(p->stage==DPI_PROBE_CONNECT){int error=0;socklen_t len=sizeof(error);
            if(getsockopt(p->fd,SOL_SOCKET,SO_ERROR,&error,&len)||error){complete(ps,i,now,fn,ctx,false);return;}
            p->stage=DPI_PROBE_TLS;
        }
        if(p->stage==DPI_PROBE_TLS){int r=SSL_connect(p->tls);
            if(r!=1){if(ssl_retry(p,r))return;
                unsigned long error=ERR_peek_last_error();const char *reason=ERR_reason_error_string(error);
                printf("event=tls-error errno=%d openssl=%lu reason=%s\n",errno,error,reason?reason:"none");fflush(stdout);
                if(SSL_get_verify_result(p->tls)!=X509_V_OK)p->failure=DPI_PROBE_FAILURE_CERTIFICATE;
                complete(ps,i,now,fn,ctx,false);return;}
            if(SSL_get_verify_result(p->tls)!=X509_V_OK){p->failure=DPI_PROBE_FAILURE_CERTIFICATE;complete(ps,i,now,fn,ctx,false);return;}
            p->certificate_verified=true;p->handshake_ms=now;
            if(!p->request_length){complete(ps,i,now,fn,ctx,true);return;}
            p->stage=DPI_PROBE_WRITE;
        }
        if(p->stage==DPI_PROBE_WRITE){int r=SSL_write(p->tls,p->request+p->request_sent,(int)(p->request_length-p->request_sent));
            if(r<=0){if(ssl_retry(p,r))return;complete(ps,i,now,fn,ctx,false);return;}
            p->request_sent+=(size_t)r;if(p->request_sent<p->request_length)continue;p->stage=DPI_PROBE_READ;p->events=POLLIN;if(ps->sample)p->last_body_ms=now;
        }
        if(p->stage==DPI_PROBE_READ){uint8_t buffer[2048];size_t want=sizeof(buffer);
            if(ps->sample&&sample_cap-p->body_bytes<want)want=(size_t)(sample_cap-p->body_bytes);
            int r=SSL_read(p->tls,buffer,(int)want);
            if(r<=0){if(ssl_retry(p,r))return;
                bool closed=SSL_get_error(p->tls,r)==SSL_ERROR_ZERO_RETURN;
                bool finished=closed&&p->headers_done&&!p->chunked&&!p->length_known;
                if(closed&&!finished&&(p->headers_done||p->header_length))p->failure=DPI_PROBE_FAILURE_APPLICATION;
                complete(ps,i,now,fn,ctx,finished);return;}
            if(ps->sample){p->sample_wire+=(unsigned)r;
                if(p->sample_wire>98304){complete(ps,i,now,fn,ctx,false);return;}}
            uint64_t before_body=p->body_bytes;
            size_t off=0;
            while(off<(size_t)r&&!p->headers_done){
                if(p->header_length+1>=sizeof(p->header)){p->failure=DPI_PROBE_FAILURE_APPLICATION;complete(ps,i,now,fn,ctx,false);return;}
                p->header[p->header_length++]=(char)buffer[off++];
                if(p->header_length>=4&&!memcmp(p->header+p->header_length-4,"\r\n\r\n",4)&&parse_headers(p)<0){
                    p->failure=DPI_PROBE_FAILURE_APPLICATION;complete(ps,i,now,fn,ctx,false);return;}
            }
            if(p->headers_done&&off<(size_t)r&&dpi_probe_body(p,buffer+off,(size_t)r-off)){
                p->failure=DPI_PROBE_FAILURE_APPLICATION;complete(ps,i,now,fn,ctx,false);return;}
            if(ps->sample&&p->headers_done&&p->body_bytes>=sample_cap){
                /* This tests prefix reachability, not necessarily
                 * full-body proof for the per-target learner. */
                p->sample_prefix=!(p->chunk_done||(p->length_known&&p->content_length==p->body_bytes));
                complete(ps,i,now,fn,ctx,true);return;
            }
            if(p->body_bytes>before_body)p->last_body_ms=now;
            if(p->leg.volume&&p->body_bytes>DPI_TCP_1620_MAX){
                /* Proof is a verified body crossing the cutoff, not EOF. Keep
                 * the GET bounded even if the origin ignores the Range. */
                complete(ps,i,now,fn,ctx,true);return;}
            if(p->headers_done&&p->body_bytes&&!p->progress_reported){
                p->progress_reported=true;
                struct dpi_probe_result progress={.progress_only=true,.modification_applied=p->modification_applied,
                    .tls_exchange_ok=true,.certificate_ok=p->certificate_verified,.unique_bytes=p->body_bytes};
                if(fn)fn(ctx,&p->leg,&progress,false,now);
                if(p->stage==DPI_PROBE_UNUSED)return;
            }
            if(p->headers_done&&(p->chunk_done||(p->length_known&&p->body_bytes==p->content_length))){
                complete(ps,i,now,fn,ctx,true);return;}
        }
    }
}
const struct dpi_recipe *dpi_probe_recipe(const struct dpi_probes *ps,const struct pkt *packet) {
    for(unsigned i=0;i<DPI_MAX_LEGS;++i){const struct dpi_probe *p=&ps->legs[i];
        if(p->stage!=DPI_PROBE_UNUSED && packet->family==p->leg.target.family&&packet->proto==p->leg.target.proto &&
           packet->sport==p->local_port&&packet->dport==p->leg.target.port&&
           !memcmp(packet->src,p->local_address,16)&&!memcmp(packet->dst,p->leg.target.address,16))return &p->leg.recipe;
    }
    return NULL;
}

void dpi_probe_applied(struct dpi_probes *ps,const struct pkt *packet) {
    const struct dpi_recipe *recipe=dpi_probe_recipe(ps,packet);
    if(recipe)for(unsigned i=0;i<DPI_MAX_LEGS;++i)if(&ps->legs[i].leg.recipe==recipe)ps->legs[i].modification_applied=true;
}
