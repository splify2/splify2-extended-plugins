#ifndef RECHECK_BGPICK_H
#define RECHECK_BGPICK_H
#include "probe.h"
#include <sys/types.h>
#define BG_GROUPS 2
#define BG_HOSTS 40
#define BG_SAMPLE 3
#define BG_PROFILES 3
#define BG_PACKET_LIMIT 512u
#define BG_COOLDOWN 900000u
struct bg_result { unsigned profile,ok,total; uint64_t at; };
struct bg_group {
    char hosts[BG_HOSTS][254]; unsigned count,offset; bool custom;
    struct bg_result result;
    struct {uint64_t host; bool ok;} health[8]; unsigned observations;
};
struct bgpick {
    struct bg_group group[BG_GROUPS];
    struct dpi_target targets[BG_GROUPS][BG_SAMPLE];
    struct dpi_probes probes; /* private legs, borrowed TLS context */
    unsigned hours,g,h,profile,score[BG_GROUPS][BG_PROFILES],packets,attempts;
    uint64_t due,earliest,end,pace,started;
    pid_t resolver; int pipe;
    bool running,resolving;
};
int bg_init(struct bgpick *,SSL_CTX *,const char *file,unsigned hours);
void bg_reset(struct bgpick *,uint64_t now);
void bg_close(struct bgpick *);
void bg_tick(struct bgpick *,uint64_t now,uint32_t epoch,const char *iface,uint32_t mark,bool busy,short events);
const struct dpi_recipe *bg_default(const struct bgpick *,const struct dpi_target *,unsigned *group);
void bg_health(struct bgpick *,unsigned group,uint64_t host,bool ok,uint64_t now);
int bg_json(const struct bgpick *,char *,size_t);
#endif
