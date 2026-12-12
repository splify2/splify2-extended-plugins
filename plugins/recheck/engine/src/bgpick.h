#ifndef RECHECK_BGPICK_H
#define RECHECK_BGPICK_H
#include "probe.h"
#include <sys/types.h>
enum bg_group_id { BG_SITES, BG_YOUTUBE, BG_CDN, BG_GROUPS };
enum bg_lane_id { BG_TCP_SITES, BG_TCP_YOUTUBE, BG_TCP_CDN, BG_QUIC_SITES, BG_QUIC_YOUTUBE, BG_LANES };
#define BG_HOSTS 40
#define BG_PROFILES 15 /* longest catalog row, without the NULL end */
#define BG_PACE_MS 200u
#define BG_PROBE_MS 6000u
#define BG_DNS_SECONDS 120u
#define BG_ATTEMPT_LIMIT 2200u /* 2080 slots for three custom groups of 40 + retries */
#define BG_ROUND_MS 14400000u /* 4h: DNS + 2080 x (6s timeout + pacing) + slack */
#define BG_LEG_PACKET_LIMIT 64u /* NFQUEUE prefix and generated packets, not wire traffic */
#define BG_PACKET_LIMIT (BG_ATTEMPT_LIMIT * BG_LEG_PACKET_LIMIT)
#define BG_COOLDOWN 900000u
#define BG_JSON_CAP 1280u
#define BG_CDN_BYTES (24u * 1024u)
struct bg_result { unsigned profile,ok,total,direct,dead,hosts,unresolved; uint64_t at; bool no_bypass; };
struct bg_group {
    char hosts[BG_HOSTS][254]; unsigned count; bool custom;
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
    struct dpi_target targets[BG_GROUPS][BG_HOSTS];
    struct dpi_probes probes; /* private legs, borrowed TLS and QUIC contexts */
    uint64_t candidates,covered; /* host masks for the current lane */
    unsigned hours,lane,h,profile,score,packets,leg_packets,attempts;
    uint64_t due,earliest,end,pace,started;
    const char *resolve_bin,*resolve_spec,*resolve_state;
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
