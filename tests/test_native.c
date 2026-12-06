#define _GNU_SOURCE
#include "backend.h"
#include "nfqueue.h"
#include "state.h"
#include "hello.h"
#include "detector.h"
#include "../vendor/zapret2/google_tls_seed.h"
#include <arpa/inet.h>
#include <assert.h>
#include <dirent.h>
#include <linux/netlink.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/netfilter/nfnetlink_queue.h>
#include <linux/netfilter/nfnetlink_conntrack.h>
#include <linux/netfilter/nf_conntrack_common.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/stat.h>
#include <inttypes.h>
static void put16(uint8_t *p,unsigned n){p[0]=(uint8_t)(n>>8);p[1]=(uint8_t)n;}
static void put32(uint8_t *p,uint32_t n){p[0]=(uint8_t)(n>>24);p[1]=(uint8_t)(n>>16);p[2]=(uint8_t)(n>>8);p[3]=(uint8_t)n;}
static size_t hello_for(uint8_t *b,bool v6,bool timestamps,const char *host,bool suffix) {
    size_t hostlen=strlen(host),h=0;
    uint8_t tls[512]={22,3,3,0,0,1,0,0,0,3,3};h=43;
    tls[h++]=0;put16(tls+h,2);h+=2;tls[h++]=0x13;tls[h++]=1;tls[h++]=1;tls[h++]=0;
    size_t extlen=h;h+=2;put16(tls+h,0);h+=2;put16(tls+h,(unsigned)(hostlen+5));h+=2;
    put16(tls+h,(unsigned)(hostlen+3));h+=2;tls[h++]=0;put16(tls+h,(unsigned)hostlen);h+=2;memcpy(tls+h,host,hostlen);h+=hostlen;
    if(suffix){put16(tls+h,21);put16(tls+h+2,1);tls[h+4]=0;h+=5;}
    put16(tls+extlen,(unsigned)(h-extlen-2));put16(tls+3,(unsigned)(h-5));put32(tls+5,(uint32_t)((1u<<24)|(h-9)));
    size_t ip=v6?40:20,tcp=timestamps?32:20;memset(b,0,ip+tcp+h);
    if(v6){b[0]=0x60;put16(b+4,(unsigned)(tcp+h));b[6]=6;b[7]=56;b[23]=1;b[39]=2;}
    else{b[0]=0x45;put16(b+2,(unsigned)(ip+tcp+h));b[8]=56;b[9]=6;b[12]=192;b[15]=1;b[16]=203;b[19]=2;}
    put16(b+ip,50000);put16(b+ip+2,443);put32(b+ip+4,UINT32_MAX-40);put32(b+ip+8,100);
    b[ip+12]=(uint8_t)(tcp/4<<4);b[ip+13]=0x18;put16(b+ip+14,4096);
    if(timestamps){b[ip+20]=1;b[ip+21]=1;b[ip+22]=8;b[ip+23]=10;put32(b+ip+24,50000);put32(b+ip+28,60000);}
    memcpy(b+ip+tcp,tls,h);assert(!dpi_packet_checksums(b,ip+tcp+h));return ip+tcp+h;
}
static size_t hello(uint8_t *b,bool v6,bool timestamps) {
    return hello_for(b,v6,timestamps,"service.example.org",false);
}
static uint16_t folded(const uint8_t *p,size_t n,uint32_t sum){for(size_t i=0;i<n;i+=2)sum+=(unsigned)p[i]<<8|(i+1<n?p[i+1]:0);while(sum>>16)sum=(sum&65535)+(sum>>16);return (uint16_t)sum;}
static void checksums(const uint8_t *b,size_t n,bool badsum){
    bool v6=b[0]>>4==6;size_t off=v6?40:20;uint32_t sum=folded(b+(v6?8:12),v6?32:8,0)+6+(uint32_t)(n-off);
    assert((folded(b+off,n-off,sum)==65535)!=badsum);
    if(!v6)assert(folded(b,20,0)==65535);
}
static void packets(void){
    static struct dpi_batch batch;_Alignas(8) uint8_t b[1024],original[1024];
    for(unsigned version=0;version<2;++version){size_t n=hello(b,version!=0,true);memcpy(original,b,n);
        struct pkt source;assert(!pkt_parse(b,n,&source));char name[254];assert(pkt_sni(&source,name,sizeof(name))==strlen("service.example.org"));
        size_t prefix=(size_t)(source.pl-b);
        for(size_t captured=0;captured<n;++captured){struct pkt metadata;
            int result=pkt_parse_headers(b,captured,&metadata);
            if(captured<prefix){assert(result<0);continue;}
            assert(!result&&!metadata.pl&&metadata.pl_len==source.pl_len&&metadata.kind==PL_OTHER);
            assert(metadata.tcp_header_len==source.tcp_header_len&&metadata.tcp_options==source.tcp_options);
            assert(metadata.family==source.family&&metadata.proto==6&&metadata.seq==source.seq&&metadata.ack==source.ack);
            assert(metadata.tcp_flags==source.tcp_flags&&metadata.win==source.win);
            assert(!pkt_sni(&metadata,name,sizeof(name)));
        }
        const char *recipes[]={"split","disorder","fake:md5","fake:badseq","fake:badsum","fake:ts","fake:md5,split","fake:md5,disorder","fake:ts,split","fake:md5+ts","fake:badseq+badsum"};
        for(unsigned i=0;i<sizeof(recipes)/sizeof(*recipes);++i){struct dpi_recipe r;assert(!dpi_recipe_parse(recipes[i],&r));
            assert(dpi_backend_build(b,n,&r,&batch)==1);assert(!memcmp(b,original,n));
            unsigned originals=0;uint8_t reassembled[512]={0};size_t copied=0;
            for(unsigned j=0;j<batch.count;++j){const struct dpi_generated *g=&batch.packets[j];struct pkt p;assert(!pkt_parse(g->data,g->length,&p));
                bool fake=r.mods[0].kind==DPI_MOD_FAKE_TLS&&j<r.mods[0].repeats;
                checksums(g->data,g->length,fake&&(r.mods[0].fooling&DPI_FOOL_BADSUM));
                if(fake){if(r.mods[0].fooling&DPI_FOOL_BADSEQ)assert(p.seq==source.seq-10000u);
                    char fake_name[254];assert(pkt_sni(&p,fake_name,sizeof(fake_name))>0);assert(strcmp(name,fake_name));
                    if(r.mods[0].fooling&DPI_FOOL_MD5)assert((p.pl-g->data)==(source.pl-b)+20);
                }else{uint32_t offset=p.seq-source.seq;assert(offset+p.pl_len<=source.pl_len);memcpy(reassembled+offset,p.pl,p.pl_len);copied+=p.pl_len;++originals;}
            }
            if(batch.drop_original){assert(originals==3&&copied==source.pl_len);assert(!memcmp(reassembled,source.pl,source.pl_len));}
        }
        struct dpi_recipe r;assert(!dpi_recipe_parse("split,fake:md5",&r));assert(!dpi_backend_supported(&r,6));
    }
    size_t n=hello(b,false,false);struct dpi_recipe r;assert(!dpi_recipe_parse("fake:ts",&r));assert(dpi_backend_build(b,n,&r,&batch)==0);
    for(size_t cut=0;cut<n;++cut)(void)dpi_backend_build(b,cut,&r,&batch);
}
static void client_capabilities(void){
    uint8_t b[1024];struct pkt p;struct dpi_recipe ts,md5,split,badseq;
    assert(!dpi_recipe_parse("fake:ts,split",&ts));assert(!dpi_recipe_parse("fake:md5",&md5));
    assert(!dpi_recipe_parse("split",&split));assert(!dpi_recipe_parse("fake:badseq",&badseq));
    for(unsigned v6=0;v6<2;++v6){
        size_t n=hello(b,v6!=0,false);assert(!pkt_parse(b,n,&p));
        assert(dpi_backend_client_capabilities(&p)==6&&!dpi_backend_client_supported(&ts,&p));
        assert(dpi_backend_client_supported(&md5,&p));
        n=hello(b,v6!=0,true);assert(!pkt_parse(b,n,&p));
        assert(dpi_backend_client_capabilities(&p)==7&&dpi_backend_client_supported(&ts,&p));
        n=hello(b,v6!=0,false);assert(!pkt_parse(b,n,&p));size_t ip=v6?40:20;
        memmove(b+ip+52,b+ip+20,p.pl_len);memset(b+ip+20,1,32);b[ip+12]=0xd0;n+=32;
        if(v6)put16(b+4,(unsigned)(n-40));else put16(b+2,(unsigned)n);
        assert(!pkt_parse(b,n,&p));assert(!dpi_backend_client_supported(&md5,&p));assert(dpi_backend_client_supported(&badseq,&p));
        b[ip+20]=19;b[ip+21]=18;assert(!pkt_parse(b,n,&p));
        assert(!dpi_backend_client_supported(&split,&p));assert(!dpi_backend_client_supported(&md5,&p));
        b[ip+21]=1;assert(!pkt_parse(b,n,&p));assert(!(p.tcp_options&PKT_TCP_OPTIONS_VALID));
        assert(!dpi_backend_client_supported(&badseq,&p));
    }
}
static size_t attr(uint8_t *b,size_t off,unsigned type,const void *data,size_t n){struct nlattr *a=(struct nlattr *)(b+off);a->nla_type=(uint16_t)type;a->nla_len=(uint16_t)(n+sizeof(*a));memcpy(b+off+sizeof(*a),data,n);return off+NLA_ALIGN(a->nla_len);}
static void nfqueue(uint8_t transport){
    _Alignas(8) uint8_t b[1024]={0},ct[128]={0};struct nlmsghdr *h=(struct nlmsghdr *)b;
    h->nlmsg_type=(NFNL_SUBSYS_QUEUE<<8)|NFQNL_MSG_PACKET;size_t off=NLMSG_HDRLEN+sizeof(struct nfgenmsg);
    struct nfqnl_msg_packet_hdr ph={.packet_id=htonl(42),.hw_protocol=htons(0x800)};
    off=attr(b,off,NFQA_PACKET_HDR,&ph,sizeof(ph));uint32_t id=htonl(123),info=htonl(IP_CT_ESTABLISHED_REPLY);uint16_t zone=htons(7);
    size_t cn=attr(ct,0,CTA_ID,&id,4);cn=attr(ct,cn,CTA_ZONE,&zone,2);
    _Alignas(8) uint8_t tuple[128]={0},ip[64]={0},proto[64]={0};uint8_t source[4]={10,8,1,101},tcp=transport;uint16_t sport=htons(50000);
    size_t in=attr(ip,0,CTA_IP_V4_SRC,source,4),pn=attr(proto,0,CTA_PROTO_NUM,&tcp,1);pn=attr(proto,pn,CTA_PROTO_SRC_PORT,&sport,2);
    size_t tn=attr(tuple,0,CTA_TUPLE_IP|NLA_F_NESTED,ip,in);tn=attr(tuple,tn,CTA_TUPLE_PROTO|NLA_F_NESTED,proto,pn);
    cn=attr(ct,cn,CTA_TUPLE_ORIG|NLA_F_NESTED,tuple,tn);
    off=attr(b,off,NFQA_CT|NLA_F_NESTED,ct,cn);off=attr(b,off,NFQA_CT_INFO,&info,4);h->nlmsg_len=(uint32_t)off;
    struct dpi_nfq_packet p;assert(!dpi_nfq_decode(b,off,&p));assert(p.has_id&&p.id==42&&p.tracked&&p.reply&&p.flow_id==((UINT64_C(7)<<32)|123));
    assert(p.original_tuple&&p.original_family==4&&p.original_sport==50000&&!memcmp(p.original_source,source,4));
    for(size_t n=0;n<off;++n)assert(dpi_nfq_decode(b,n,&p)==-1);
    struct nlattr *a=(struct nlattr *)(b+NLMSG_HDRLEN+sizeof(struct nfgenmsg));a->nla_len=1;assert(dpi_nfq_decode(b,off,&p)==-1);
}
static void state(void){
    static struct dpi_picker p,q;dpi_picker_init(&p);dpi_picker_init(&q);
    struct dpi_target key={.family=4,.proto=6,.port=443,.path_epoch=9};key.address[0]=203;key.address[3]=1;strcpy(key.host,"example.org");
    struct dpi_cache_entry *c=dpi_pick_slot(&p,&key);c->used=c->confirmed=true;c->expires_ms=100000;
    assert(!dpi_recipe_parse("fake:md5,split",&c->winner));c->history.successes[0]=3;c->history.trials[0]=5;
    c->winner.mods[1].overlap=1;
    dpi_history_record(&c->history,&c->winner,DPI_STAGE_BODY,6,true);
    char directory[]="/tmp/steer-dpi-state-test-XXXXXX";assert(mkdtemp(directory));char path[512];snprintf(path,sizeof(path),"%s/cache",directory);
    assert(!dpi_state_save(path,&p,1000,1000000));assert(dpi_state_load(path,&q,9,10,1001000)==1);
    const struct dpi_cache_entry *loaded=dpi_pick_cached(&q,&c->target,10);assert(loaded);
    assert(loaded->expires_ms==98010&&loaded->winner.count==2&&loaded->history.successes[0]==3);
    assert(loaded->winner.mods[1].overlap==1);
    assert(loaded->history.group_tries[DPI_STAGE_BODY][DPI_GROUP_FAKE_SPLIT]==1&&loaded->history.group_ok[DPI_STAGE_BODY][DPI_GROUP_FAKE_SPLIT]==1); /* итоги семейства переживают снимок */
    assert(loaded->history.outcomes[0].signature==dpi_recipe_signature(&c->winner));
    assert(loaded->history.outcomes[0].capabilities==6&&loaded->history.outcomes[0].stage==DPI_STAGE_BODY);
    dpi_picker_reset(&q);assert(!dpi_state_load(path,&q,10,10,1001000));assert(!dpi_state_load(path,&q,9,10,2000000));
    /* A backwards wall clock keeps only a hint, never a revived lease. */
    assert(dpi_state_load(path,&q,9,10,999999)==1);
    assert(!dpi_pick_cached(&q,&c->target,10));assert(dpi_pick_exact_prior(&q,&c->target,10));
    dpi_picker_reset(&q);
    c->learned_until_ms=1000+DPI_LEARNED_MS;
    assert(!dpi_recipe_parse("fake:ts,split",&c->backup));
    assert(!dpi_state_save(path,&p,1000,1000000));
    assert(dpi_state_load(path,&q,9,10,1200000)==1);
    assert(!dpi_pick_cached(&q,&c->target,10));
    const struct dpi_recipe *hint=dpi_pick_exact_prior(&q,&c->target,10);assert(hint&&hint->id==c->winner.id);
    assert(dpi_pick_count(&q)==1);{struct dpi_cache_entry *r=dpi_pick_slot(&q,&c->target);assert(r->backup.id==c->backup.id&&r->history.trials[0]==5);}
    dpi_picker_reset(&q);assert(!dpi_state_load(path,&q,10,10,1200000));
    assert(!dpi_state_load(path,&q,9,10,1000000+DPI_LEARNED_MS+1));
    /* A malformed tail cannot partially commit records into a live picker. */
    unsigned before=dpi_pick_count(&q);
    FILE *tail=fopen(path,"a");assert(tail);fputs("truncated",tail);assert(!fclose(tail));
    assert(dpi_state_load(path,&q,9,10,1200000)==-1);assert(dpi_pick_count(&q)==before);
    assert(!unlink(path));assert(!rmdir(directory));
}
static void take_family(void *ctx,const struct dpi_family_prior *f) {*(struct dpi_family_prior *)ctx=*f;}
static void family_state(void){
    static struct dpi_picker p,q;dpi_picker_init(&p);dpi_picker_init(&q);
    struct dpi_recipe r;assert(!dpi_recipe_parse("fake:md5,disorder",&r));
    struct dpi_probe_result proof={.status=200,.modification_applied=true,.exchange_ok=true,.certificate_ok=true,.body_complete=true,.unique_bytes=DPI_MEDIA_BODY_BYTES};
    struct dpi_target t={.family=4,.proto=6,.port=443,.path_epoch=9};t.address[0]=203;
    for(unsigned i=0;i<4;++i){t.address[3]=(uint8_t)(i+1);snprintf(t.host,sizeof(t.host),"r%u.googlevideo.com",i);
        struct dpi_cache_entry c={.used=true,.target=t,.winner=r,.expires_ms=10000};dpi_pick_restore(&p,&c);
        assert(dpi_pick_confirm(&p,&t,r.id,&proof,100+i));}
    for(unsigned i=0;i<4;++i){snprintf(t.host,sizeof(t.host),"r%u.googlevideo.com",i);t.address[3]=(uint8_t)(i+1);
        struct dpi_cache_entry *c=dpi_pick_slot(&p,&t);assert(dpi_pick_folded(&p,c,104));
        c->rechecking=true;assert(!dpi_pick_folded(&p,c,104));c->rechecking=false;
        c->trial_started_ms=1;assert(!dpi_pick_folded(&p,c,104));c->trial_started_ms=0;
    }
    char directory[]="/tmp/recheck-family-state-XXXXXX";assert(mkdtemp(directory));char path[512];snprintf(path,sizeof(path),"%s/cache",directory);
    assert(!dpi_state_save(path,&p,1000,1000000));assert(dpi_state_load(path,&q,9,10,4000000)==0);
    FILE *snapshot=fopen(path,"r");assert(snapshot);char line[1536];unsigned rows=0,families=0;
    while(fgets(line,sizeof(line),snapshot)){if(line[0]=='F')++families;else if(line[0]!='D')++rows;}
    fclose(snapshot);assert(families==3&&rows==0); /* four exact proofs fold into priors: eTLD+1, service group, network path */
    t.address[3]=1;strcpy(t.host,"r0.googlevideo.com");assert(!dpi_pick_cached(&q,&t,10));
    t.address[3]=99;strcpy(t.host,"new.googlevideo.com");
    assert(!dpi_pick_cached(&q,&t,10));const struct dpi_recipe *hint=dpi_pick_host_prior(&q,&t,10);assert(hint&&hint->id==r.id);
    /* Группа сервисов и путь сети переживают снимок так же, как eTLD+1. */
    {struct dpi_target other=t;other.address[0]=172;strcpy(other.host,"www.youtube.com");
     hint=dpi_pick_host_prior(&q,&other,10);assert(hint&&hint->id==r.id);
     other=t;strcpy(other.host,"somewhere.example.net");hint=dpi_pick_host_prior(&q,&other,10);assert(hint&&hint->id==r.id);}
    /* A negative outcome for the family winner stays exact in the snapshot. */
    t.address[3]=1;strcpy(t.host,"r0.googlevideo.com");
    dpi_pick_record_context(&p,&t,&r,false,true,DPI_STAGE_BODY,0);
    assert(!dpi_state_save(path,&p,1000,1000000));dpi_picker_reset(&q);
    assert(dpi_state_load(path,&q,9,10,4000000)==1);
    assert(dpi_pick_exact_prior(&q,&t,10));
    const struct dpi_mod_history *history=dpi_pick_history(&q,&t);assert(history&&history->outcomes[0].trials==1&&!history->outcomes[0].successes);
    t.address[3]=2;strcpy(t.host,"r1.googlevideo.com");assert(!dpi_pick_exact_prior(&q,&t,10));
    t.path_epoch=10;assert(!dpi_pick_host_prior(&q,&t,10));t.path_epoch=9;
    struct dpi_family_prior bad={0};dpi_pick_family_each(&q,take_family,&bad);
    strcpy(bad.suffix,"co.uk");assert(!dpi_pick_family_restore(&q,&bad));
    strcpy(bad.suffix,"googlevideo.com");bad.member_hash[1]=bad.member_hash[0];assert(!dpi_pick_family_restore(&q,&bad));
    assert(!unlink(path));assert(!rmdir(directory));
}
static void state_migration(void){
    /* Файл DPI7, записанный прежним кодом: читается, а новая запись — DPI9. */
    static struct dpi_picker p,q;dpi_picker_init(&p);dpi_picker_init(&q);
    char directory[]="/tmp/recheck-migration-XXXXXX";assert(mkdtemp(directory));char path[512];snprintf(path,sizeof(path),"%s/cache",directory);
    FILE *in=fopen("tests/fixtures/state-dpi7.txt","r");assert(in);FILE *out=fopen(path,"w");assert(out);assert(!fchmod(fileno(out),0600));
    int ch;while((ch=fgetc(in))!=EOF)fputc(ch,out);fclose(in);assert(!fclose(out));
    assert(dpi_state_load(path,&p,9,10,1001000)==3);
    struct dpi_target t={.family=4,.proto=6,.port=443,.path_epoch=9};t.address[0]=203;t.address[3]=1;strcpy(t.host,"example.org");
    const struct dpi_cache_entry *c=dpi_pick_cached(&p,&t,10);assert(c&&c->confirmed&&c->expires_ms==98010);
    assert(c->winner.count==2&&c->winner.mods[1].overlap==1&&c->backup.count==2&&c->history.successes[0]==3&&c->history.trials[0]==5);
    assert(c->history.outcomes[0].signature&&c->history.outcomes[1].signature);
    t.address[3]=77;strcpy(t.host,"failed.example.org");
    const struct dpi_mod_history *h=dpi_pick_history(&p,&t);assert(h&&h->outcomes[0].trials==1&&!dpi_pick_cached(&p,&t,10));
    t.address[3]=99;strcpy(t.host,"new.googlevideo.com");assert(dpi_pick_host_prior(&p,&t,10));
    /* Минимальная строка DPI8 с историей без победителя: в ней ещё нет доказательства. */
    out=fopen(path,"w");assert(out);fputs("DPI8 1000000\nE 0 0 4 6 443 9 0 203.0.0.77 failed.example.org 0 0",out);
    for(unsigned j=0;j<DPI_MOD_KINDS;++j)fputs(" 0 0",out);
    fputs(" 1060000 0 0 1 77 0 1 1 0 0 0\n",out);assert(!fclose(out));
    assert(dpi_state_load(path,&q,9,10,1001000)==1);
    t.address[3]=77;strcpy(t.host,"failed.example.org");c=dpi_pick_slot(&q,&t);
    assert(!c->confirmed&&!c->winner.id&&!c->evidence.reason&&c->history.outcomes[0].signature==77);dpi_picker_reset(&q);
    /* Переписанное в DPI9 читается так же. */
    assert(!dpi_state_save(path,&p,10,1001000));
    FILE *head=fopen(path,"r");char line[16];assert(head&&fgets(line,sizeof(line),head)&&!memcmp(line,"DPI9 ",5));fclose(head);
    assert(dpi_state_load(path,&q,9,10,1001000)==3);
    t.address[3]=1;strcpy(t.host,"example.org");c=dpi_pick_cached(&q,&t,10);assert(c&&c->winner.mods[1].overlap==1&&c->backup.count==2);
    t.address[3]=99;strcpy(t.host,"new.googlevideo.com");assert(dpi_pick_host_prior(&q,&t,10));
    assert(!unlink(path));assert(!rmdir(directory));
}
static void state_size(void){
    /* Больше 64 КБ: сохраняется и загружается целиком. */
    static struct dpi_picker p,q;dpi_picker_init(&p);dpi_picker_init(&q);
    struct dpi_recipe r;assert(!dpi_recipe_parse("fake:md5,split",&r));
    for(unsigned i=0;i<3000;++i){struct dpi_target t={.family=4,.proto=6,.port=443,.path_epoch=9};
        t.address[0]=203;t.address[2]=(uint8_t)(i>>8);t.address[3]=(uint8_t)i;snprintf(t.host,sizeof(t.host),"site%u.example%u.org",i,i%97);
        struct dpi_cache_entry c={.used=true,.confirmed=true,.target=t,.winner=r,.expires_ms=100000,.learned_until_ms=1000+DPI_LEARNED_MS};dpi_pick_restore(&p,&c);}
    char directory[]="/tmp/recheck-size-XXXXXX";assert(mkdtemp(directory));char path[512];snprintf(path,sizeof(path),"%s/cache",directory);
    assert(!dpi_state_save(path,&p,1000,1000000));
    struct stat st;assert(!stat(path,&st)&&st.st_size>65536);
    assert(dpi_state_load(path,&q,9,10,1001000)==3000&&dpi_pick_count(&q)==3000);
    /* Повторная запись поверх старого файла атомарна: временных файлов не остаётся. */
    assert(!dpi_state_save(path,&p,1000,1000000));
    DIR *d=opendir(directory);assert(d);unsigned files=0;for(struct dirent *e;(e=readdir(d));)files+=e->d_name[0]!='.';closedir(d);assert(files==1);
    assert(!unlink(path));assert(!rmdir(directory));
}
static void denied_state(void){
    /* Отказ от семьи для имени — часть записи и переживает снимок. */
    static struct dpi_picker p,q;dpi_picker_init(&p);dpi_picker_init(&q);
    struct dpi_recipe r;assert(!dpi_recipe_parse("split",&r));
    struct dpi_target t={.family=4,.proto=6,.port=443,.path_epoch=9};t.address[0]=203;t.address[3]=5;strcpy(t.host,"odd.example.org");
    struct dpi_cache_entry c={.used=true,.target=t,.winner=r,.expires_ms=100000,.learned_until_ms=1000+DPI_TLS_LEARNED_MS,.family_denied=true};dpi_pick_restore(&p,&c);
    char directory[]="/tmp/recheck-denied-XXXXXX";assert(mkdtemp(directory));char path[512];snprintf(path,sizeof(path),"%s/cache",directory);
    assert(!dpi_state_save(path,&p,1000,1000000));assert(dpi_state_load(path,&q,9,10,1000100)==1);
    assert(dpi_pick_slot(&q,&t)->family_denied);
    assert(!unlink(path));assert(!rmdir(directory));
}
static void discovery_state(void){
    /* Класс discovery хранится строкой F с внутренним ключом и переживает снимок. */
    static struct dpi_picker p,q;dpi_picker_init(&p);dpi_picker_init(&q);
    struct dpi_recipe r;assert(!dpi_recipe_parse("stun-fake",&r));
    struct dpi_target t={.family=4,.proto=17,.variant=4,.port=50000,.path_epoch=9};t.address[0]=162;
    for(unsigned i=0;i<3;++i){t.address[3]=(uint8_t)(i+1);t.port=(uint16_t)(50000+i);dpi_pick_discovery_learn(&p,&t,&r,100+i);}
    assert(dpi_pick_discovery_prior(&p,&t,110));
    char directory[]="/tmp/recheck-discovery-XXXXXX";assert(mkdtemp(directory));char path[512];snprintf(path,sizeof(path),"%s/cache",directory);
    assert(!dpi_state_save(path,&p,1000,1000000));assert(dpi_state_load(path,&q,9,10,1000100)==0);
    assert(dpi_pick_discovery_prior(&q,&t,10));
    assert(!unlink(path));assert(!rmdir(directory));
}
static void predict_state(void){
    /* История предсказателя переживает снимок и не переходит на другой путь сети. */
    static struct dpi_picker p,q;dpi_picker_init(&p);dpi_picker_init(&q);dpi_pick_expire(&p,1000);
    struct dpi_recipe base[DPI_MAX_CANDIDATES],pool[DPI_MAX_CANDIDATES];dpi_compose(6,NULL,base);
    struct dpi_target t={.family=4,.proto=6,.port=443,.path_epoch=9};t.address[0]=203;t.address[2]=113;
    for(unsigned i=0;i<3;++i){snprintf(t.host,sizeof(t.host),"v%u.video.example",i);t.address[3]=(uint8_t)(i+1);
        dpi_pick_note_class(&p,&t,DPI_TLS_SILENT);dpi_pick_record_context(&p,&t,&base[3],true,true,DPI_STAGE_BODY,0);}
    char directory[]="/tmp/recheck-predict-XXXXXX";assert(mkdtemp(directory));char path[512];snprintf(path,sizeof(path),"%s/cache",directory);
    assert(!dpi_state_save(path,&p,1000,1000000));
    strcpy(t.host,"v9.video.example");t.address[3]=9;
    memcpy(pool,base,sizeof(pool));dpi_pick_note_class(&q,&t,DPI_TLS_SILENT);assert(!dpi_pick_predict(&q,&t,pool,DPI_POOL_SIZE,10));
    dpi_state_load(path,&q,9,10,1000100);
    memcpy(pool,base,sizeof(pool));dpi_pick_note_class(&q,&t,DPI_TLS_SILENT);
    assert(dpi_pick_predict(&q,&t,pool,DPI_POOL_SIZE,10)&&pool[0].id==base[3].id);
    dpi_picker_reset(&q);dpi_state_load(path,&q,10,10,1000100); /* другой путь: строк нет */
    t.path_epoch=10;memcpy(pool,base,sizeof(pool));dpi_pick_note_class(&q,&t,DPI_TLS_SILENT);
    assert(!dpi_pick_predict(&q,&t,pool,DPI_POOL_SIZE,10)&&!dpi_predict_count(q.predict));
    assert(!unlink(path));assert(!rmdir(directory));
}
static void tls_family_state(void){
    static struct dpi_picker p,q;dpi_picker_init(&p);dpi_picker_init(&q);
    struct dpi_recipe r;assert(!dpi_recipe_parse("fake:badseq,split",&r));
    struct dpi_probe_result proof={.modification_applied=true,.certificate_ok=true,.tls_exchange_ok=true};
    struct dpi_target t={.family=4,.proto=6,.port=443,.path_epoch=9};t.address[0]=203;
    for(unsigned i=0;i<4;++i){snprintf(t.host,sizeof(t.host),"r%u.cdn.test",i);assert(dpi_pick_tls_learn(&p,&t,&r,&proof,100+i));}
    char directory[]="/tmp/recheck-tls-family-state-XXXXXX";assert(mkdtemp(directory));char path[512];snprintf(path,sizeof(path),"%s/cache",directory);
    assert(!dpi_state_save(path,&p,1000,1000000));assert(dpi_state_load(path,&q,9,10,1000010)==0);
    strcpy(t.host,"fresh.cdn.test");const struct dpi_recipe *hint=dpi_pick_family_candidate(&q,&t,10);assert(hint&&hint->id==r.id);
    assert(!dpi_pick_cached(&q,&t,10));assert(dpi_pick_family_trial(&q,&t,10));assert(!dpi_pick_cached(&q,&t,11));
    dpi_picker_reset(&q);assert(dpi_state_load(path,&q,9,10,1000000+DPI_TLS_FAMILY_MS)==0);
    assert(!dpi_pick_family_candidate(&q,&t,10));
    assert(!unlink(path));assert(!rmdir(directory));
}
static void subnet_state(void){
    /* Подсеть /24 и /48 с одним подтверждённым именем переживает снимок и служит соседям. */
    static struct dpi_picker p,q;dpi_picker_init(&p);dpi_picker_init(&q);
    struct dpi_recipe r;assert(!dpi_recipe_parse("fake:badseq,split",&r));
    struct dpi_probe_result proof={.modification_applied=true,.certificate_ok=true,.tls_exchange_ok=true};
    struct dpi_target a={.family=4,.proto=6,.port=443,.path_epoch=9};a.address[0]=198;a.address[1]=51;a.address[2]=100;a.address[3]=1;strcpy(a.host,"a.one.example");
    struct dpi_target v={.family=6,.proto=6,.port=443,.path_epoch=9};v.address[0]=0x20;v.address[1]=1;v.address[2]=0x0d;v.address[3]=0xb8;v.address[4]=1;v.address[5]=2;v.address[15]=1;strcpy(v.host,"six.one.example");
    assert(dpi_pick_tls_learn(&p,&a,&r,&proof,100));assert(dpi_pick_tls_learn(&p,&v,&r,&proof,100));
    char directory[]="/tmp/recheck-subnet-state-XXXXXX";assert(mkdtemp(directory));char path[512];snprintf(path,sizeof(path),"%s/cache",directory);
    assert(!dpi_state_save(path,&p,1000,1000000));assert(dpi_state_load(path,&q,9,10,1000010)==0);
    struct dpi_target n=a;n.address[3]=200;strcpy(n.host,"b.two.example");
    const struct dpi_recipe *hit=dpi_pick_family_candidate(&q,&n,10);assert(hit&&hit->id==r.id);
    struct dpi_target w=v;w.address[9]=7;w.address[15]=3;strcpy(w.host,"six.two.example");
    hit=dpi_pick_family_candidate(&q,&w,10);assert(hit&&hit->id==r.id);
    n.address[2]=101;assert(!dpi_pick_family_candidate(&q,&n,10));
    /* Загрузка в picker с заданным пределом не превышает его и не падает. */
    dpi_picker_reset(&q);assert(dpi_picker_set_limits(&q,16,16,16));
    assert(dpi_state_load(path,&q,9,10,1000010)==0&&dpi_pick_family_count(&q)<=16);
    assert(!unlink(path));assert(!rmdir(directory));
}
static void legacy_state(void){
    static struct dpi_picker p;
    char directory[]="/tmp/recheck-legacy-state-XXXXXX";assert(mkdtemp(directory));char path[512];snprintf(path,sizeof(path),"%s/cache",directory);
    struct dpi_target t={.family=4,.proto=6,.port=443,.path_epoch=9};t.address[0]=203;t.address[3]=1;strcpy(t.host,"example.org");
    for(unsigned version=1;version<=6;++version){
        FILE *f=fopen(path,"w");assert(f);assert(!fchmod(fileno(f),0600));
        fprintf(f,"DPI%u 1000000\n1001000 0 4 6 443 9%s 203.0.0.1 example.org 1 1 %u 1 0 0%s",version,version>=5?" 0":"",DPI_MOD_SPLIT,version>=2?" 0":"");
        unsigned kinds=version<3?DPI_MOD_IPFRAG:version<4?DPI_MOD_QUIC_SPLIT:version<5?DPI_MOD_FAKE_STUN:DPI_MOD_KINDS;
        for(unsigned i=0;i<kinds;++i)fputs(" 0 0",f);
        if(version==6)fprintf(f," %" PRIu64 " 0 0",UINT64_C(1000000)+DPI_TLS_LEARNED_MS);
        fputc('\n',f);assert(!fclose(f));dpi_picker_reset(&p);
        assert(dpi_state_load(path,&p,9,100,1000000)==1);assert(dpi_pick_cached(&p,&t,100));
        dpi_picker_reset(&p);assert(dpi_state_load(path,&p,9,100,2000000)==1);
        assert(!dpi_pick_cached(&p,&t,100));assert(dpi_pick_exact_prior(&p,&t,100));
        dpi_picker_reset(&p);assert(!dpi_state_load(path,&p,9,100,1000000+DPI_TLS_LEARNED_MS+1));
    }
    assert(!unlink(path));assert(!rmdir(directory));
}
static void negative_history_state(void){
    static struct dpi_picker p,q;dpi_picker_init(&p);dpi_picker_init(&q);
    struct dpi_target t={.family=4,.proto=6,.port=443,.path_epoch=9};t.address[0]=203;t.address[3]=1;strcpy(t.host,"failed.example.org");
    struct dpi_recipe r;assert(!dpi_recipe_parse("fake:badseq",&r));
    dpi_pick_record_context(&p,&t,&r,false,true,DPI_STAGE_HANDSHAKE,6);dpi_pick_pause(&p,&t,1000);
    char directory[]="/tmp/recheck-negative-history-XXXXXX";assert(mkdtemp(directory));char path[512];snprintf(path,sizeof(path),"%s/cache",directory);
    assert(!dpi_state_save(path,&p,1000,1000000));assert(dpi_state_load(path,&q,9,10,1001000)==1);
    const struct dpi_mod_history *h=dpi_pick_history(&q,&t);assert(h&&h->outcomes[0].signature==dpi_recipe_signature(&r));
    assert(h->outcomes[0].trials==1&&!h->outcomes[0].successes);
    assert(!dpi_pick_cached(&q,&t,10)&&!dpi_pick_host_prior(&q,&t,10)&&!dpi_pick_trial(&q,&t,10));
    assert(!unlink(path));assert(!rmdir(directory));
}
static void fragmented(void){
    uint8_t b[1024];static struct dpi_hellos hs;static struct dpi_batch batch;
    size_t n=hello(b,false,false);struct pkt p;assert(!pkt_parse(b,n,&p));
    size_t host,len,extension;assert(!pkt_tls_sni_span(&p,&host,&len,&extension));
    struct dpi_hello_name name;struct pkt first=p;size_t prefix=(size_t)(p.pl-b),boundary=host-2;
    first.pl_len=boundary;assert(!dpi_hello_feed(&hs,1,&first,100,&name));
    struct pkt tail=p;tail.seq+=(uint32_t)boundary;tail.pl+=boundary;tail.pl_len-=boundary;tail.kind=PL_OTHER;
    assert(dpi_hello_feed(&hs,1,&tail,101,&name));assert(!strcmp(name.host,"service.example.org")&&name.cut>0);
    uint8_t segment[1024];memcpy(segment,b,prefix);memcpy(segment+prefix,tail.pl,tail.pl_len);put16(segment+2,(unsigned)(prefix+tail.pl_len));put32(segment+24,tail.seq);
    assert(!dpi_packet_checksums(segment,prefix+tail.pl_len));struct dpi_recipe r;assert(!dpi_recipe_parse("disorder",&r));
    assert(dpi_backend_cut(segment,prefix+tail.pl_len,&r,name.cut,name.extension_cut,&batch)==1);
    uint8_t restored[512]={0};for(unsigned j=0;j<batch.count;++j){struct pkt q;assert(!pkt_parse(batch.packets[j].data,batch.packets[j].length,&q));checksums(batch.packets[j].data,batch.packets[j].length,false);memcpy(restored+(uint32_t)(q.seq-tail.seq),q.pl,q.pl_len);}
    assert(!memcmp(restored,tail.pl,tail.pl_len));
    assert(!dpi_recipe_parse("fake:md5",&r));
    assert(dpi_backend_hello(segment,prefix+tail.pl_len,&r,name.record,name.record_length,name.sequence,name.cut,name.extension_cut,&batch)==1);
    assert(!batch.drop_original&&batch.count==1);struct pkt fake;assert(!pkt_parse(batch.packets[0].data,batch.packets[0].length,&fake));
    assert(fake.seq==p.seq);char fake_host[254];assert(pkt_sni(&fake,fake_host,sizeof(fake_host))&&strcmp(fake_host,name.host));
    checksums(batch.packets[0].data,batch.packets[0].length,false);
    assert(dpi_hello_feed(&hs,1,&tail,102,&name)); /* retransmission */
    struct pkt application=p;uint8_t encrypted[]={23,3,3,0,1,0x42};
    application.seq+=(uint32_t)p.pl_len;application.pl=encrypted;application.pl_len=sizeof(encrypted);application.kind=PL_TLS_DATA;
    assert(!dpi_hello_feed(&hs,1,&application,103,&name)&&!name.record&&!name.host[0]);
    assert(dpi_hello_feed(&hs,1,&tail,104,&name)); /* hello retransmission still works */
    assert(!dpi_hello_feed(&hs,1,&tail,2200,&name)); /* expired continuation */
    assert(!dpi_hello_feed(&hs,2,&first,3000,&name));uint8_t changed[512];memcpy(changed,first.pl,first.pl_len);changed[10]^=1;first.pl=changed;
    assert(!dpi_hello_feed(&hs,2,&first,3001,&name));assert(!dpi_hello_feed(&hs,2,&tail,3002,&name));
    for(unsigned v=0;v<2;++v){n=hello(b,v!=0,false);assert(!pkt_parse(b,n,&p));uint8_t client[16]={10,8,1,101};
        struct dpi_generated reset;assert(!dpi_backend_reset(&p,client,50123,&reset));struct pkt q;assert(!pkt_parse(reset.data,reset.length,&q));
        assert(q.tcp_flags==PKT_F_RST&&q.seq==p.ack&&q.sport==p.dport&&q.dport==50123&&!q.pl_len);
        assert(!memcmp(q.src,p.dst,16)&&!memcmp(q.dst,client,16));checksums(reset.data,reset.length,false);
    }
}
static void large_fake(void){
    uint8_t b[4096],assembled[4096]={0};size_t n=hello(b,false,true),prefix=52,extra=2204;
    put16(b+n,21);put16(b+n+2,2200);memset(b+n+4,0,2200);
    unsigned ext=(unsigned)b[prefix+50]<<8|b[prefix+51];put16(b+prefix+50,ext+(unsigned)extra);
    n+=extra;put16(b+2,(unsigned)n);put16(b+prefix+3,(unsigned)(n-prefix-5));put32(b+prefix+5,(1u<<24)|(uint32_t)(n-prefix-9));
    assert(!dpi_packet_checksums(b,n));struct pkt p;assert(!pkt_parse(b,n,&p));
    static struct dpi_batch batch;struct dpi_recipe r;assert(!dpi_recipe_parse("fake:md5",&r));assert(dpi_backend_build(b,n,&r,&batch)==1);assert(batch.count==2);
    size_t copied=0;for(unsigned j=0;j<batch.count;++j){struct pkt q;assert(batch.packets[j].length<=1400);assert(!pkt_parse(batch.packets[j].data,batch.packets[j].length,&q));checksums(batch.packets[j].data,batch.packets[j].length,false);memcpy(assembled+(uint32_t)(q.seq-p.seq),q.pl,q.pl_len);copied+=q.pl_len;}
    assert(copied==p.pl_len);struct pkt full=p;full.pl=assembled;char name[254];assert(pkt_sni(&full,name,sizeof(name))&&strcmp(name,"service.example.org"));
}
static void overlap(void){
    uint8_t b[1024],bytes[512];static struct dpi_batch batch;
    for(unsigned v=0;v<2;++v){size_t n=hello(b,v!=0,true);struct pkt p;assert(!pkt_parse(b,n,&p));
        const char *text[]={"split:ovl1","disorder:ovl1"};
        for(unsigned i=0;i<2;++i){struct dpi_recipe r;assert(!dpi_recipe_parse(text[i],&r));assert(r.mods[0].overlap==1);assert(dpi_backend_build(b,n,&r,&batch)==1);memset(bytes,0,sizeof(bytes));
            size_t total=0;for(unsigned j=0;j<batch.count;++j){struct pkt q;assert(!pkt_parse(batch.packets[j].data,batch.packets[j].length,&q));checksums(batch.packets[j].data,batch.packets[j].length,false);
                uint32_t off=q.seq-p.seq;size_t skip=off==UINT32_MAX?1:0;if(skip){assert(q.pl[0]==0);off=0;}
                assert(off+q.pl_len-skip<=p.pl_len);memcpy(bytes+off,q.pl+skip,q.pl_len-skip);total+=q.pl_len-skip;
            }
            assert(total==p.pl_len&&!memcmp(bytes,p.pl,p.pl_len));
        }
    }
}
static void hostfake_test(void){
    uint8_t b[1024],bytes[512];static struct dpi_batch batch;
    for(unsigned v=0;v<4;++v){size_t n=hello(b,(v&1)!=0,true);struct pkt p;assert(!pkt_parse(b,n,&p));size_t host,len,ext;assert(!pkt_tls_sni_span(&p,&host,&len,&ext));
        struct dpi_recipe r;assert(!dpi_recipe_parse(v<2?"hostfake:md5":"hostfake:md5:ozon",&r));assert(dpi_backend_supported(&r,6));assert(dpi_backend_build(b,n,&r,&batch)==1);assert(batch.count==4&&batch.drop_original);
        memset(bytes,0,sizeof(bytes));size_t total=0,fakes=0;
        for(unsigned j=0;j<batch.count;++j){struct pkt q;assert(!pkt_parse(batch.packets[j].data,batch.packets[j].length,&q));checksums(batch.packets[j].data,batch.packets[j].length,false);
            if((size_t)(q.pl-batch.packets[j].data)==(size_t)(p.pl-b)+20){++fakes;assert(q.seq==p.seq+(uint32_t)host&&q.pl_len==len&&memcmp(q.pl,p.pl+host,len));}
            else{uint32_t offset=q.seq-p.seq;assert(offset+q.pl_len<=p.pl_len);memcpy(bytes+offset,q.pl,q.pl_len);total+=q.pl_len;}
        }
        assert(fakes==2&&total==p.pl_len&&!memcmp(bytes,p.pl,p.pl_len));
    }
}
static void step2_tcp(void){
    struct dpi_target video={.proto=6,.port=443,.host="r1.googlevideo.com"};
    struct dpi_target discord={.proto=6,.port=8443,.host="lax.discord.media"};
    struct dpi_recipe pool[DPI_MAX_CANDIDATES],media[DPI_MAX_CANDIDATES];
    assert(dpi_compose_target(&video,NULL,DPI_STAGE_HANDSHAKE,7,pool)==14);
    assert(dpi_compose_target(&discord,NULL,DPI_STAGE_HANDSHAKE,7,media)==11);
    static struct dpi_batch batch,assembled;
    uint8_t b[1024],first[1024];
    for(unsigned v=0;v<2;++v)for(unsigned i=0;i<5;++i){
        size_t ip=v?40:20,n=hello_for(b,v!=0,true,i==4?discord.host:video.host,true);
        if(i==4)put16(b+ip+2,discord.port);
        assert(!dpi_packet_checksums(b,n));struct pkt p;assert(!pkt_parse(b,n,&p));
        size_t prefix=(size_t)(p.pl-b);
        const struct dpi_recipe *r=i<4?&pool[1+i]:&media[0];
        /* Разметка fixture: SNI type на 52, имя на 61, googlevideo начинается на 64. */
        size_t host=61,len=strlen(i==4?discord.host:video.host);
        assert(!memcmp(p.pl+host,i==4?discord.host:video.host,len));
        const size_t slices[][6]={{0,host,host+len},{0,1,53,p.pl_len},{0,1,p.pl_len},
                                 {0,1,69,host+len-1,p.pl_len},{0,2,p.pl_len}};
        const unsigned packets[]={5,3,2,4,2};
        assert(dpi_backend_build(b,n,r,&batch)==1&&batch.count==packets[i]&&batch.drop_original);
        /* У удержанного начала есть тот же TCP заголовок, но только первые 16 байт TLS. */
        size_t partial=prefix+16;memcpy(first,b,partial);
        put16(first+(v?4:2),(unsigned)(partial-(v?40:0)));
        assert(!dpi_packet_checksums(first,partial));
        assert(!dpi_backend_build(first,partial,r,&assembled));
        assert(!dpi_backend_cut(first,partial,r,1,2,&assembled));
        assert(dpi_backend_record(first,partial,r,p.pl,p.pl_len,p.seq,&assembled)==1);
        assert(assembled.count==batch.count&&assembled.drop_original);
        for(unsigned j=0;j<batch.count;++j){
            const struct dpi_generated *g=&batch.packets[j];struct pkt q;
            assert(!pkt_parse(g->data,g->length,&q));checksums(g->data,g->length,false);
            size_t off,bytes,overlap=0;
            bool fake=i==0&&(j==1||j==3);
            if(!i){off=j==4?host+len:j?host:0;bytes=j==4?p.pl_len-off:j?len:host;}
            else{
                unsigned k=i==3?batch.count-1-j:j;
                off=slices[i][k];bytes=slices[i][k+1]-off;
                if(!j)overlap=i==1?1:i==2?681:i==4?652:0;
            }
            assert(q.seq==p.seq+(uint32_t)off-(uint32_t)overlap&&q.pl_len==bytes+overlap);
            assert(q.ack==p.ack&&q.dport==p.dport&&q.sport==p.sport);
            assert(!memcmp(g->data+ip+24,fake?"\xff\xf7\x9b\x90":"\x00\x00\xc3\x50",4));
            assert(!memcmp(g->data+ip+28,b+ip+28,4));
            if(fake){
                assert(!memcmp(q.pl+len-11,".google.com",11));
                assert(q.pl[0]>='a'&&q.pl[0]<='z');
                for(size_t k=1;k<len-11;++k)assert((q.pl[k]>='a'&&q.pl[k]<='z')||(q.pl[k]>='0'&&q.pl[k]<='9'));
                if(j==3)assert(g->length==batch.packets[1].length&&!memcmp(g->data,batch.packets[1].data,g->length));
            }else{
                if(overlap==1)assert(q.pl[0]==0);
                else if(overlap)assert(!memcmp(q.pl,dpi_google_tls_seed,overlap));
                assert(!memcmp(q.pl+overlap,p.pl+off,bytes));
                assert(assembled.packets[j].length==g->length&&!memcmp(assembled.packets[j].data,g->data,g->length));
            }
        }
        if(!i){n=hello_for(b,v!=0,false,video.host,true);assert(!dpi_backend_build(b,n,r,&batch)&&!batch.count&&!batch.drop_original);}
    }
}
int main(void){subnet_state();predict_state();discovery_state();denied_state();state_migration();state_size();tls_family_state();negative_history_state();client_capabilities();packets();nfqueue(6);nfqueue(17);state();family_state();legacy_state();fragmented();large_fake();overlap();hostfake_test();step2_tcp();puts("native packet/netlink/state/fragment/reset tests passed (including step 2 TCP)");return 0;}
