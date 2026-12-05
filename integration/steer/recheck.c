/* SPDX-License-Identifier: GPL-3.0-only
 * Controller adapter only. No recheck engine code is linked into steer. */
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include "spec.h"
#include "ir.h"
#include "procscan.h"
#define RECHECK_BASE 9000
#define RECHECK_PROBE 0x1000u
#define RECHECK_OWN 0xe0000000u
static int queue_of(const struct output *o){return RECHECK_BASE+2*out_mark_slot(o);}
static int parse(struct output *o,const struct out_keys *k,struct err *e){
    if(o->device[0]||k->devices_n)return err_set(e,"outputs.%s: recheck has no routing device",o->name);
    if(k->opts_file[0]){
        if(k->opts_file[0]!='/'||!label_ok(k->opts_file))return err_set(e,"outputs.%s: absolute recheck config path required",o->name);
        snprintf(o->zp.opts,sizeof(o->zp.opts),"%s",k->opts_file);
    }else snprintf(o->zp.opts,sizeof(o->zp.opts),"%s/recheck/%.180s.conf",plat()->etc_dir,o->name);
    return 0;
}
static void keys_of(const struct output *o,struct out_keys *k){snprintf(k->opts_file,sizeof(k->opts_file),"%s",o->zp.opts);}
static int check(const struct spec *sp,const struct output *o,struct err *e){
    (void)sp;
    if(o->on_fail==FAIL_ZAPRET)return err_set(e,"outputs.%s: recheck supports on_fail direct or drop",o->name);
    return 0;
}
static int health(const struct spec *sp,const struct output *o,const char *dev){
    (void)sp;(void)dev;char needle[80];int q=queue_of(o);
    snprintf(needle,sizeof(needle),"steer-dpi-live --queue %d",q);
    if(!proc_cmdline_find(needle,1))return 0;
    FILE *f=fopen("/proc/net/netfilter/nfnetlink_queue","r");if(!f)return 0;
    char line[256];unsigned n;int prefix=0,watch=0;
    while(fgets(line,sizeof(line),f))if(sscanf(line,"%u",&n)==1){prefix|=n==(unsigned)q;watch|=n==(unsigned)(q+1);}
    fclose(f);return prefix&&watch;
}
static void status(FILE *f,const struct spec *sp,const struct output *o){
    int q=queue_of(o);
    fprintf(f,",\"queue\":%d,\"watch_queue\":%d,\"config\":\"%s\",\"up\":%s",q,q+1,o->zp.opts,health(sp,o,NULL)?"true":"false");
}
static int helper(const struct spec *sp,const struct output *o,struct kind_helper *h){
    (void)sp;int fd=open(o->zp.opts,O_RDONLY|O_NONBLOCK);if(fd<0)return -1;
    struct stat st;if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_size>8192){close(fd);return -1;}
    int q=queue_of(o);h->marks=1;
    snprintf(h->cmd,sizeof(h->cmd),"steer-dpi-live");snprintf(h->prog,sizeof(h->prog),"steer-recheck");
    snprintf(h->arg[0],sizeof(h->arg[0]),"%d",q);snprintf(h->arg[1],sizeof(h->arg[1]),"%s",o->zp.opts);
    kind_sig_mix(&h->sig,&q,sizeof(q));kind_sig_mix(&h->sig,o->zp.opts,strlen(o->zp.opts));
    FILE *f=fdopen(fd,"r");if(!f){close(fd);return -1;}if(f){char b[1024];size_t n;while((n=fread(b,1,sizeof(b),f)))kind_sig_mix(&h->sig,b,n);fclose(f);}
    return 0;
}
static void chains(struct nft_table *t){
    struct nft_rule *r;struct nft_chain *c;
    c=ir_base_chain_add(t,"recheck_own","filter","output",NULL,-401);r=ir_rule(c);
    ir_x(r,"meta mark and 0x%08x == 0x%08x",RECHECK_OWN,RECHECK_OWN);ir_notrack(r);
    ir_base_chain_add(t,"recheck_probe","filter","output","mangle",0);
    ir_base_chain_add(t,"recheck_out","filter","postrouting","srcnat",4);
    ir_base_chain_add(t,"recheck_in","filter","prerouting","mangle",1);
    ir_base_chain_add(t,"recheck_watch_out","filter","postrouting","srcnat",5);
    ir_base_chain_add(t,"recheck_watch_in","filter","prerouting","mangle",2);
}
static struct nft_rule *target_rule(struct nft_table *t,const char *chain,const struct output *o){
    struct nft_rule *r=ir_rule(ir_chain_find(t,chain));
    ir_x(r,"ct mark and 0x%08x == 0x%08x",STEER_MARK_MASK,o->mark);return r;
}
static void emit(struct nft_rs *rs,const struct spec *sp,const struct output *o){
    (void)sp;struct nft_table *t=ir_table_find(rs,NFT_FAM_INET,NULL);if(!ir_chain_find(t,"recheck_out"))chains(t);
    int q=queue_of(o);struct nft_rule *r=ir_rule(ir_chain_find(t,"recheck_probe"));
    ir_x(r,"meta mark and 0x%08x == 0x%08x",STEER_MARK_MASK|RECHECK_PROBE,o->mark|RECHECK_PROBE);
    ir_x(r,"ct mark set ct mark and 0x%08x or 0x%08x",~STEER_MARK_MASK,o->mark|RECHECK_PROBE);
    r=target_rule(t,"recheck_out",o);ir_x(r,"meta l4proto { tcp, udp }");ir_x(r,"ct direction original");
    ir_x(r,"ct original packets 1-12");ir_markset(r,"meta mark set mark and 0x%08x",~ZAPRET_SKIP_MARK);
    ir_x(r,"queue num %d%s",q,o->on_fail==FAIL_DROP?"":" bypass");ir_comment(r,"steer:recheck:%s",o->name);
    r=target_rule(t,"recheck_in",o);ir_x(r,"meta l4proto { tcp, udp }");ir_x(r,"ct direction reply");
    ir_x(r,"ct reply packets 1-8");ir_x(r,"queue num %d%s",q,o->on_fail==FAIL_DROP?"":" bypass");
    const char *watch[]={"recheck_watch_out","recheck_watch_in"};
    for(unsigned i=0;i<2;++i){r=target_rule(t,watch[i],o);ir_x(r,"meta l4proto tcp");
        ir_x(r,"ct mark and 0x1000 == 0");ir_x(r,"ct direction %s",i?"reply":"original");
        ir_x(r,"ct %s packets %s",i?"reply":"original",i?"9-65":"13-65");ir_x(r,"queue num %d bypass",q+1);
        r=target_rule(t,watch[i],o);ir_x(r,"meta l4proto tcp");ir_x(r,"ct mark and 0x1000 == 0");
        ir_x(r,"ct direction %s",i?"reply":"original");ir_x(r,"ct %s packets > 65",i?"reply":"original");
        ir_x(r,"tcp flags and (fin | rst) != 0");ir_x(r,"queue num %d bypass",q+1);
    }
}
const struct kind_ops kind_recheck={.name="recheck",.caps=KC_MARK|KC_CTMARK|KC_SKIP_ZAPRET|KC_IPV6,
    .keys=KK_OPTS,.parse=parse,.keys_of=keys_of,.check=check,.status=status,.health=health,.helper=helper,.emit=emit};
