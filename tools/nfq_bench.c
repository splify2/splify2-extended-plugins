/* Замер горячего пути NFQUEUE: потребитель очереди, приёмник и отправитель
 * датаграмм. Запускается из tests/nfq_burst.py в отдельном сетевом
 * пространстве имён; сам ничего на хосте не меняет. */
#define _GNU_SOURCE
#include "nfqueue.h"
#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <linux/netfilter.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>
static uint64_t now_us(void) {struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return (uint64_t)t.tv_sec*1000000+(unsigned)t.tv_nsec/1000;}
static int accept_all(void *ctx,const struct dpi_nfq_packet *p) {(void)p;++*(uint64_t *)ctx;return NF_ACCEPT;}
static int queue_mode(unsigned number,uint32_t length,bool fail_open,bool legacy) {
    struct dpi_nfqueue q;
#ifdef BENCH_HAS_OPEN_EX
    if(!legacy){if(dpi_nfq_open_ex(&q,(uint16_t)number,65535,length,fail_open)){perror("queue");return 1;}}
    else
#endif
    {(void)length;(void)fail_open;(void)legacy;if(dpi_nfq_open(&q,(uint16_t)number)){perror("queue");return 1;}}
    static _Alignas(8) uint8_t buffer[DPI_NFQ_BUFFER];uint64_t seen=0,start=0,last=0;
    printf("ready\n");fflush(stdout);
    for(;;){
        struct pollfd fd={.fd=q.fd,.events=POLLIN};
        int r=poll(&fd,1,1500);
        if(r<0&&errno==EINTR)continue;
        if(r==0){if(seen)break;continue;}
        for(unsigned i=0;i<16;++i){int n=dpi_nfq_read(&q,buffer,sizeof(buffer),accept_all,&seen);if(n<=0)break;
            if(!start)start=now_us();
            last=now_us();}
    }
    struct rusage u;getrusage(RUSAGE_SELF,&u);
    printf("{\"queue_seen\":%" PRIu64 ",\"overruns\":%" PRIu64 ",\"user_ms\":%.1f,\"sys_ms\":%.1f,\"busy_ms\":%.1f",
        seen,q.overruns,u.ru_utime.tv_sec*1000.0+u.ru_utime.tv_usec/1000.0,u.ru_stime.tv_sec*1000.0+u.ru_stime.tv_usec/1000.0,(last-start)/1000.0);
#ifdef BENCH_HAS_OPEN_EX
    printf(",\"verdicts\":%" PRIu64 ",\"flushes\":%" PRIu64,q.verdicts,q.flushes);
#endif
    printf("}\n");dpi_nfq_close(&q);return 0;
}
static int sink_mode(unsigned port) {
    int fd=socket(AF_INET,SOCK_DGRAM,0);struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons((uint16_t)port),.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    int big=64<<20;setsockopt(fd,SOL_SOCKET,SO_RCVBUFFORCE,&big,sizeof(big));
    if(bind(fd,(struct sockaddr *)&a,sizeof(a))){perror("sink");return 1;}
    printf("ready\n");fflush(stdout);
    uint64_t count=0;char buffer[2048];
    for(;;){struct pollfd p={.fd=fd,.events=POLLIN};int r=poll(&p,1,1500);if(r==0){if(count)break;continue;}
        if(r<0&&errno==EINTR)continue;
        while(recv(fd,buffer,sizeof(buffer),MSG_DONTWAIT)>0)++count;}
    printf("{\"sink_delivered\":%" PRIu64 "}\n",count);return 0;
}
static int send_mode(unsigned port,unsigned count) {
    int fd=socket(AF_INET,SOCK_DGRAM,0);struct sockaddr_in a={.sin_family=AF_INET,.sin_port=htons((uint16_t)port),.sin_addr.s_addr=htonl(INADDR_LOOPBACK)};
    char payload[200];memset(payload,'x',sizeof(payload));
    struct mmsghdr m[64];struct iovec v[64];
    for(unsigned i=0;i<64;++i){v[i]=(struct iovec){payload,sizeof(payload)};m[i].msg_hdr=(struct msghdr){.msg_name=&a,.msg_namelen=sizeof(a),.msg_iov=&v[i],.msg_iovlen=1};}
    unsigned sent=0;
    while(sent<count){unsigned n=count-sent<64?count-sent:64;int r=sendmmsg(fd,m,n,0);if(r<0){if(errno==EINTR||errno==EAGAIN||errno==ENOBUFS){continue;}perror("send");return 1;}sent+=(unsigned)r;}
    printf("{\"sent\":%u}\n",sent);return 0;
}
int main(int argc,char **argv) {
    if(argc>=3&&!strcmp(argv[1],"queue")){
        uint32_t length=argc>3?(uint32_t)atoi(argv[3]):4096u;
        return queue_mode((unsigned)atoi(argv[2]),length,argc>4&&!strcmp(argv[4],"failopen"),argc>5&&!strcmp(argv[5],"legacy"));}
    if(argc>=3&&!strcmp(argv[1],"sink"))return sink_mode((unsigned)atoi(argv[2]));
    if(argc>=4&&!strcmp(argv[1],"send"))return send_mode((unsigned)atoi(argv[2]),(unsigned)atoi(argv[3]));
    fprintf(stderr,"usage: nfq_bench queue N [LEN [failopen [legacy]]] | sink PORT | send PORT COUNT\n");return 2;
}
