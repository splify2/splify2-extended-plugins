#include "probe.h"
#include "detector.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
/* Два конца TLS в BIO-паре. Нет сетевых сокетов, файлов с ключами или внешнего CA. */
struct observed { bool done;struct dpi_probe_result result; };
static void observe(void *ctx,const struct dpi_leg *leg,const struct dpi_probe_result *r,bool final,uint64_t now){
    (void)leg;(void)now;
    if(final){struct observed *o=ctx;o->done=true;o->result=*r;}
}
static void tls_cases(void){
    SSL_CTX *server=SSL_CTX_new(TLS_server_method()),*client=SSL_CTX_new(TLS_client_method());assert(server&&client);
    EVP_PKEY_CTX *gen=EVP_PKEY_CTX_new_id(EVP_PKEY_EC,NULL);EVP_PKEY *key=NULL;
    assert(gen&&EVP_PKEY_keygen_init(gen)>0&&EVP_PKEY_CTX_set_ec_paramgen_curve_nid(gen,NID_X9_62_prime256v1)>0&&EVP_PKEY_keygen(gen,&key)>0);
    X509 *cert=X509_new();assert(cert&&X509_set_version(cert,2)&&ASN1_INTEGER_set(X509_get_serialNumber(cert),1));
    assert(X509_gmtime_adj(X509_getm_notBefore(cert),-60)&&X509_gmtime_adj(X509_getm_notAfter(cert),3600));
    X509_NAME *subject=X509_get_subject_name(cert);
    assert(X509_NAME_add_entry_by_txt(subject,"CN",MBSTRING_ASC,(const unsigned char *)"rr.googlevideo.com",-1,-1,0));
    assert(X509_set_issuer_name(cert,subject)&&X509_set_pubkey(cert,key)&&X509_sign(cert,key,EVP_sha256())>0);
    assert(SSL_CTX_use_certificate(server,cert)&&SSL_CTX_use_PrivateKey(server,key));
    SSL_CTX_set_verify(client,SSL_VERIFY_PEER,NULL);assert(X509_STORE_add_cert(SSL_CTX_get_cert_store(client),cert));
    static char large[70080],freeze[19000];
    const char *large_header="HTTP/1.1 200 OK\r\nContent-Length: 70000\r\n\r\n";
    strcpy(large,large_header);
    memset(large+strlen(large_header),'x',70000);
    strcpy(freeze,large_header);
    memset(freeze+strlen(large_header),'x',18*1024);
    static const struct {
        const char *response;unsigned status,bytes;enum dpi_probe_failure failure;
        unsigned sample_limit;bool prefix,stall;
    } replies[]={
        {NULL,0,0,0,0,false,false},{NULL,0,0,DPI_PROBE_FAILURE_CERTIFICATE,0,false,false},
        {"HTTP/1.1 403 Forbidden\r\n\r\n",403,0,0,0,false,false},
        {"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",200,0,0,0,false,false},
        {"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nabc",200,3,0,0,false,false},
        {"HTTP/1.1 206 Partial Content\r\nContent-Length: 3\r\n\r\nabc",206,3,0,0,false,false},
        {"HTTP/1.1 301 Moved\r\nLocation: https://other.test/\r\nContent-Length: 3\r\n\r\nabc",301,3,0,0,false,false},
        {"HTTP/1.1 404 Missing\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n",404,3,0,0,false,false},
        {"HTTP/1.1 404 Missing\r\nContent-Length: 5\r\n\r\nabc",404,3,DPI_PROBE_FAILURE_APPLICATION,0,false,false},
        {"HTTP/1.1 301 Moved\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n",301,3,DPI_PROBE_FAILURE_APPLICATION,0,false,false},
        {"HTTP/1.1 103 Early Hints\r\n\r\nHTTP/1.1 204 No Content\r\n\r\n",204,0,0,0,false,false},
        {"HTTP/1.1 304 Not Modified\r\nContent-Length: 12345\r\n\r\n",304,0,0,0,false,false},
        {"",0,0,DPI_PROBE_FAILURE_TIMEOUT,0,false,false},
        {large,200,65536,0,65536,true,false},
        {large,200,24*1024,0,24*1024,true,false},
        {freeze,200,18*1024,DPI_PROBE_FAILURE_TIMEOUT,24*1024,false,true},
        {freeze,200,18*1024,DPI_PROBE_FAILURE_APPLICATION,24*1024,false,false},
        {"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nabc",200,3,0,24*1024,false,false},
    };
    for(unsigned i=0;i<sizeof(replies)/sizeof(*replies);++i){
        const char *response=replies[i].response;
        struct dpi_probes ps={0};struct dpi_probe *p=&ps.legs[0];struct observed o={0};
        ps.sample=replies[i].sample_limit!=0;ps.sample_body_limit=replies[i].sample_limit==65536?0:replies[i].sample_limit;
        p->fd=-1;p->stage=DPI_PROBE_TLS;p->leg.target.proto=6;p->leg.deadline_ms=ps.sample?6000:100;
        p->tls=SSL_new(client);SSL *peer=SSL_new(server);BIO *a=NULL,*b=NULL;
        assert(peer&&p->tls&&BIO_new_bio_pair(&a,0,&b,ps.sample?100000:0)==1);
        SSL_set_bio(p->tls,a,a);SSL_set_bio(peer,b,b);SSL_set_accept_state(peer);
        assert(SSL_set1_host(p->tls,i==1?"wrong.test":"rr.googlevideo.com"));
        if(response){strcpy(p->request,"GET /fixture HTTP/1.1\r\n\r\n");p->request_length=strlen(p->request);}
        bool sent=false;
        for(unsigned tick=1;tick<=100&&!o.done;++tick){
            dpi_probe_step(&ps,0,POLLIN|POLLOUT,tick,observe,&o);
            if(o.done)break;
            if(!SSL_is_init_finished(peer))(void)SSL_accept(peer);
            if(response&&SSL_is_init_finished(peer)&&!sent){char buf[256];int n=SSL_read(peer,buf,sizeof(buf));
                if(n>0){assert((size_t)n==p->request_length&&!memcmp(buf,p->request,(size_t)n));
                    if(*response){assert(SSL_write(peer,response,(int)strlen(response))==(int)strlen(response));
                        if(!replies[i].stall)(void)SSL_shutdown(peer);}
                    sent=true;}}
        }
        if(replies[i].stall){assert(sent&&!o.done);dpi_probe_step(&ps,0,0,3100,observe,&o);}
        assert(o.done);const struct dpi_probe_result *r=&o.result;
        bool complete=response&&!replies[i].failure;
        assert(r->failure==replies[i].failure&&r->status==replies[i].status&&r->unique_bytes==replies[i].bytes);
        assert(r->body_complete==(complete&&!replies[i].prefix)&&r->exchange_ok==complete);
        assert(r->certificate_ok==(i!=1)&&r->tls_exchange_ok==(i!=1));
        assert(r->handshake_only==(i==0||(response&&!*response)));
        if(response)assert(sent);
        SSL_free(peer);
    }
    static const struct {
        unsigned status, length, sent, deadline;
        bool closes, volume_ok, volume_stalled;
    } volume[]={
        {200,65536,18432,4200,false,false,true},
        {200,65536,18432,1500,false,false,false}, /* still within idle budget */
        {200,65536,18432,4200,true,false,false}, /* clean close, not silence */
        {200,18432,18432,4200,false,false,false}, /* short but complete */
        {206,65536,24*1024,4200,false,false,true}, /* exact upper edge is not proof */
        {206,65536,24*1024+1,4200,false,true,false}, /* no EOF needed */
        {404,65536,25*1024,4200,false,false,false}
    };
    for(unsigned i=0;i<sizeof(volume)/sizeof(*volume);++i){
        struct dpi_probes ps={0};struct dpi_probe *p=&ps.legs[0];struct observed o={0};
        p->fd=-1;p->stage=DPI_PROBE_TLS;p->leg.target.proto=6;p->leg.volume=true;
        p->leg.deadline_ms=volume[i].deadline;
        p->tls=SSL_new(client);SSL *peer=SSL_new(server);BIO *a=NULL,*b=NULL;
        assert(peer&&p->tls&&BIO_new_bio_pair(&a,65536,&b,65536)==1);
        SSL_set_bio(p->tls,a,a);SSL_set_bio(peer,b,b);SSL_set_accept_state(peer);
        assert(SSL_set1_host(p->tls,"rr.googlevideo.com"));
        strcpy(p->request,"GET /large HTTP/1.1\r\nRange: bytes=0-65535\r\n\r\n");p->request_length=strlen(p->request);
        bool sent=false;
        for(unsigned tick=1;tick<=40&&!o.done;++tick){
            dpi_probe_step(&ps,0,POLLIN|POLLOUT,tick,observe,&o);
            if(o.done)break;
            if(!SSL_is_init_finished(peer))(void)SSL_accept(peer);
            else if(!sent){char buf[256];int n=SSL_read(peer,buf,sizeof(buf));
                if(n>0){
                    assert((size_t)n==p->request_length&&!memcmp(buf,p->request,(size_t)n));
                    n=snprintf(buf,sizeof(buf),"HTTP/1.1 %u Test\r\nContent-Length: %u\r\n\r\n",volume[i].status,volume[i].length);
                    assert(n>0&&SSL_write(peer,buf,n)==n);
                    char body[25*1024];memset(body,'x',sizeof(body));
                    assert(SSL_write(peer,body,(int)volume[i].sent)==(int)volume[i].sent);
                    if(volume[i].closes)(void)SSL_shutdown(peer);
                    sent=true;
                }
            }
        }
        if(!o.done)dpi_probe_step(&ps,0,0,volume[i].deadline,observe,&o);
        assert(sent&&o.done&&o.result.certificate_ok&&o.result.unique_bytes==volume[i].sent);
        assert(o.result.volume_ok==volume[i].volume_ok&&o.result.volume_stalled==volume[i].volume_stalled);
        if(o.result.volume_ok)assert(!o.result.body_complete&&o.result.exchange_ok);
        SSL_free(peer);
    }
    X509_free(cert);EVP_PKEY_free(key);EVP_PKEY_CTX_free(gen);SSL_CTX_free(client);SSL_CTX_free(server);
}
int main(void) {
 tls_cases();
 struct dpi_probes resources={0};
 const char *invalid[]={"http://dpi.test/file","https://user:pass@dpi.test/file","https://dpi.test/\r\nInjected: yes","https://*.test/file","https://dpi.test:0/file","https://dpi.test:65536/file","https://dpi.test/file#fragment","https://dpi.test/file?sig=secret","https://dpi.test/videoplayback/signature/secret"};
 for(unsigned i=0;i<sizeof(invalid)/sizeof(*invalid);++i)assert(dpi_probe_resource_add(&resources,invalid[i])<0&&!resources.resource_count);
 assert(!dpi_probe_resource_add(&resources,"https://DPI.test:8443/file%20name"));
 assert(!strcmp(resources.resources[0].host,"dpi.test")&&!strcmp(resources.resources[0].path,"/file%20name")&&resources.resources[0].port==8443);
 struct dpi_target target={.proto=6,.port=8443};strcpy(target.host,"dpi.test");
 assert(dpi_probe_resource_known(&resources,&target));target.port=443;assert(!dpi_probe_resource_known(&resources,&target));
 target.port=8443;target.proto=17;assert(!dpi_probe_resource_known(&resources,&target));
 target.variant=1;assert(dpi_probe_resource_known(&resources,&target)&&!strcmp(dpi_probe_path(&resources,&target),"/file%20name"));
 target.variant=2;assert(dpi_probe_resource_known(&resources,&target));
 target.variant=3;assert(!dpi_probe_resource_known(&resources,&target));
 target.variant=1;strcpy(target.host,"notgooglevideo.com");assert(!strcmp(dpi_probe_path(&resources,&target),"/"));
 strcpy(target.host,"rr.googlevideo.com.");assert(!dpi_probe_path(&resources,&target));
 strcpy(target.host,"rr.googlevideo.com");assert(!dpi_probe_path(&resources,&target));
 target.proto=6;target.variant=0;assert(!dpi_probe_path(&resources,&target));
 assert(dpi_probe_resource_add(&resources,"https://dpi.test:8443/other")<0);
 assert(!dpi_probe_resource_add(&resources,"https://rr.googlevideo.com:8443/file"));
 assert(!strcmp(dpi_probe_path(&resources,&target),"/file"));target.proto=17;target.variant=1;
 assert(!strcmp(dpi_probe_path(&resources,&target),"/file"));target.port=443;assert(!dpi_probe_path(&resources,&target));
 assert(!dpi_probe_resource_add(&resources,"https://two.test/file"));
 assert(!dpi_probe_resource_add(&resources,"https://three.test/file"));
 assert(dpi_probe_resource_add(&resources,"https://four.test/file")<0&&resources.resource_count==4);
 const char *body="3\r\nabc\r\n2;v=x\r\nde\r\n0\r\nX-Key: ok\r\n\r\n";
 for(size_t cut=0;cut<=strlen(body);++cut){struct dpi_probe p={.chunked=true};
  assert(!dpi_probe_body(&p,(const uint8_t *)body,cut));
  assert(!dpi_probe_body(&p,(const uint8_t *)body+cut,strlen(body)-cut));
  assert(p.chunk_done&&p.body_bytes==5);
  assert(dpi_probe_body(&p,(const uint8_t *)"x",1)==-1);
 }
 const char *bad[]={"z\r\n","10000000000000000\r\n","1\r\naX","0\r\nbad\r\n","1\r\na\rX"};
 for(unsigned i=0;i<sizeof(bad)/sizeof(*bad);++i){struct dpi_probe p={.chunked=true};assert(dpi_probe_body(&p,(const uint8_t *)bad[i],strlen(bad[i]))==-1);}
 struct dpi_probe partial={.chunked=true};assert(!dpi_probe_body(&partial,(const uint8_t *)"3\r\nab",5));assert(!partial.chunk_done&&partial.body_bytes==2);
 struct dpi_probe fixed={.length_known=true,.content_length=3};assert(!dpi_probe_body(&fixed,(const uint8_t *)"abc",3));assert(dpi_probe_body(&fixed,(const uint8_t *)"d",1)==-1);
 puts("TLS evidence, resource selection and chunked framing passed");return 0;
}
