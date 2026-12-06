#ifndef RECHECK_BGPICK_H
#define RECHECK_BGPICK_H
#include "probe.h"
#include <sys/types.h>
#define BG_GROUPS 2
#define BG_HOSTS 40
#define BG_SAMPLE 3
#define BG_PROFILES 15 /* longest catalog row, without the NULL end */
#define BG_LANES (BG_GROUPS * 2) /* sites/youtube for TCP, then for QUIC v1 */
#define BG_ATTEMPT_LIMIT 240u
#define BG_ROUND_MS 1200000u /* 20 min: 3 hosts x ~13 shapes x 4 lanes, 200 ms pacing */
#define BG_PACKET_LIMIT 6144u
#define BG_COOLDOWN 900000u
struct bg_result { unsigned profile,ok,total; uint64_t at; };
struct bg_group {
    char hosts[BG_HOSTS][254]; unsigned count,offset; bool custom;
};
struct bg_lane {
    struct bg_result result;
    struct {uint64_t host; bool ok;} health[8]; unsigned observations;
};
struct bgpick {
    struct bg_group group[BG_GROUPS];
    struct bg_lane lanes[BG_LANES];
    struct bg_result pending[BG_LANES];
    uint32_t epoch;
    struct dpi_target targets[BG_GROUPS][BG_SAMPLE];
    struct dpi_probes probes; /* private legs, borrowed TLS and QUIC contexts */
    unsigned hours,lane,h,profile,score,packets,attempts;
    uint64_t due,earliest,end,pace,started;
    pid_t resolver; int pipe;
    bool running,resolving;
};
int bg_init(struct bgpick *,const struct dpi_probes *,const char *file,unsigned hours);
void bg_reset(struct bgpick *,uint64_t now);
void bg_close(struct bgpick *);
void bg_tick(struct bgpick *,uint64_t now,uint32_t epoch,const char *iface,uint32_t mark,bool busy,short events);
const struct dpi_recipe *bg_default(const struct bgpick *,const struct dpi_target *,unsigned *lane);
void bg_health(struct bgpick *,unsigned lane,uint64_t host,bool ok,uint64_t now);
int bg_json(const struct bgpick *,char *,size_t);
#endif
