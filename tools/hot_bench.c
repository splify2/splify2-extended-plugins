/* Микрозамер горячего пути без сети: сборка поддельных кадров TLS и QUIC,
 * опрос монитора, загрузка состояния. Одна программа собирается и со старым,
 * и с новым кодом (определение BENCH_NEW), числа — нс на вызов. */
#define _GNU_SOURCE
#include "monitor.h"
#include "backend.h"
#include "quic_session.h"
#include "quic_transform.h"
#include "state.h"
#include <assert.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
static uint64_t ns(void) {struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return (uint64_t)t.tv_sec*1000000000u+(unsigned)t.tv_nsec;}
static void put16(uint8_t *b,unsigned v){b[0]=(uint8_t)(v>>8);b[1]=(uint8_t)v;}
static void put32(uint8_t *b,uint32_t v){put16(b,v>>16);put16(b+2,v&65535);}
static size_t hello(uint8_t *b) {
    const char *host="service.example.org";size_t hostlen=strlen(host),h=0;
    uint8_t tls[512]={22,3,3,0,0,1,0,0,0,3,3};h=43;
    tls[h++]=0;put16(tls+h,2);h+=2;tls[h++]=0x13;tls[h++]=1;tls[h++]=1;tls[h++]=0;
    size_t extlen=h;h+=2;put16(tls+h,0);h+=2;put16(tls+h,(unsigned)(hostlen+5));h+=2;
    put16(tls+h,(unsigned)(hostlen+3));h+=2;tls[h++]=0;put16(tls+h,(unsigned)hostlen);h+=2;memcpy(tls+h,host,hostlen);h+=hostlen;
    put16(tls+extlen,(unsigned)(h-extlen-2));put16(tls+3,(unsigned)(h-5));put32(tls+5,(uint32_t)((1u<<24)|(h-9)));
    size_t ip=20,tcp=20;memset(b,0,ip+tcp+h);
    b[0]=0x45;put16(b+2,(unsigned)(ip+tcp+h));b[8]=56;b[9]=6;b[12]=192;b[15]=1;b[16]=203;b[19]=2;
    put16(b+ip,50000);put16(b+ip+2,443);put32(b+ip+4,1000);put32(b+ip+8,100);
    b[ip+12]=(uint8_t)(tcp/4<<4);b[ip+13]=0x18;put16(b+ip+14,4096);
    memcpy(b+ip+tcp,tls,h);assert(!dpi_packet_checksums(b,ip+tcp+h));return ip+tcp+h;
}
static void report(const char *name,unsigned n,uint64_t start) {printf("%s=%.0f\n",name,(double)(ns()-start)/n);}
static void flow_event(void *c,uint64_t id,const struct dpi_target *t,enum dpi_signal s,uint64_t a,uint64_t b){(void)c;(void)id;(void)t;(void)s;(void)a;(void)b;}
int main(int argc,char **argv) {
    static struct dpi_batch batch;_Alignas(8) uint8_t b[1024];
    size_t n=hello(b);struct dpi_recipe fake,split;assert(!dpi_recipe_parse("fake:md5",&fake)&&!dpi_recipe_parse("split",&split));
    unsigned rounds=200000;uint64_t t0=ns();
    for(unsigned i=0;i<rounds;++i)assert(dpi_backend_build(b,n,&fake,&batch)==1);
    report("tls_fake_build_ns",rounds,t0);
    t0=ns();for(unsigned i=0;i<rounds;++i)assert(dpi_backend_build(b,n,&split,&batch)==1);
    report("tls_split_build_ns",rounds,t0);
    /* QUIC Initial RFC 9001 в UDP/IPv4. */
    FILE *f=fopen("tests/fixtures/quic-rfc9001-client.hex","r");assert(f);uint8_t body[2048];size_t bn=0;unsigned byte;
    while(fscanf(f,"%2x",&byte)==1)body[bn++]=(uint8_t)byte;
    fclose(f);
    uint8_t udp[2048];memset(udp,0,28);udp[0]=0x45;udp[8]=56;udp[9]=17;udp[12]=192;udp[15]=1;udp[16]=203;udp[19]=2;
    put16(udp+2,(unsigned)(28+bn));put16(udp+20,50000);put16(udp+22,443);put16(udp+24,(unsigned)(8+bn));memcpy(udp+28,body,bn);
    assert(!dpi_packet_checksums(udp,28+bn));
    struct dpi_quic_header h;assert(!dpi_quic_header(body,bn,&h));
    struct dpi_quic_keys keys;assert(!dpi_quic_keys(h.version,h.dcid,h.dcid_len,false,&keys));
    static struct dpi_quic_open opened;assert(!dpi_quic_open(body,bn,&keys,0,&opened));
    struct dpi_recipe qfake;assert(!dpi_recipe_parse("quic-fake",&qfake));
    rounds=20000;t0=ns();
    for(unsigned i=0;i<rounds;++i)assert(dpi_quic_backend(udp,28+bn,&qfake,&opened,&keys,0,&batch)==1);
    report("quic_fake_build_ns",rounds,t0);
    t0=ns();for(unsigned i=0;i<rounds;++i)assert(!dpi_quic_keys(h.version,h.dcid,h.dcid_len,false,&keys));
    report("quic_keys_same_dcid_ns",rounds,t0);
    /* Монитор: опрос при F живых потоках и вставка нового потока. */
    unsigned flows=argc>1?(unsigned)atoi(argv[1]):200;
    static struct dpi_monitor m;dpi_monitor_init(&m,1);
    uint8_t syn[60]={0};syn[0]=0x45;put16(syn+2,40);syn[8]=56;syn[9]=6;syn[12]=192;syn[15]=1;syn[16]=203;syn[19]=2;
    put16(syn+20,50000);put16(syn+22,443);syn[32]=0x50;syn[33]=0x02;assert(!dpi_packet_checksums(syn,40));
    t0=ns();for(unsigned i=0;i<flows;++i)dpi_monitor_packet(&m,i+1,false,syn,40,1000,flow_event,NULL);
    report("monitor_new_flow_ns",flows,t0);
    rounds=2000;t0=ns();for(unsigned i=0;i<rounds;++i)dpi_monitor_tick(&m,1001,flow_event,NULL);
    report("monitor_tick_ns",rounds,t0);
    printf("monitor_flows_kept=%u\n",
#ifdef BENCH_NEW
        m.count
#else
        (unsigned)flows>256?256u:flows
#endif
    );
    return 0;
}
