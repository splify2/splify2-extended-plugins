# ReCheck — самостоятельная служба обхода DPI на трафике, который идёт из сети напрямую в WAN.
# Общие функции службы (/etc/init.d/recheck), хука WAN и методов rpcd. Своя таблица nftables
# `inet recheck`, свои очереди; ни splify2, ни ядро steer не нужны.
#
# Метки: пакеты ядра steer и уведённые в туннели (0x40000000) не трогаются; свои порождённые
# пакеты движок метит 0xe0000000 (снимаются с conntrack), пробы — 0x1000.
# Очереди: 4350 — первые пакеты соединений, 4351 — наблюдение (вне 4340/4341 у splify2).

RECHECK_BIN=${RECHECK_BIN:-/usr/sbin/steer-dpi-live}
RECHECK_TABLE=recheck
RECHECK_QUEUE=4350
RECHECK_WATCH=4351
RECHECK_RUN=${RECHECK_RUN:-/var/run/recheck}
RECHECK_STATE_FLASH=/etc/recheck/cache.state
RECHECK_STATE_TMP=/tmp/recheck.state

rc_get() {  # КЛЮЧ [УМОЛЧАНИЕ]
    _v="$(uci -q get "recheck.main.$1" 2>/dev/null)"
    printf '%s' "${_v:-$2}"
}

rc_list() {  # КЛЮЧ
    uci -q get "recheck.main.$1" 2>/dev/null | tr ' ' '\n'
}

# Логическое имя WAN (netifd) и его устройство; устройство — из netifd, иначе маршрут по умолчанию.
rc_wan_logical() { rc_get wan wan; }

rc_wan_dev() {
    _l="$(rc_wan_logical)"
    _d="$(ubus -t 2 call "network.interface.$_l" status 2>/dev/null | jsonfilter -e '@.l3_device' 2>/dev/null)"
    [ -n "$_d" ] || _d="$(ip -4 route show default 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1)"
    [ -n "$_d" ] || _d="$(ip -6 route show default 2>/dev/null | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1)"
    printf '%s' "$_d"
}

# Устройства сети: из настройки lan_devices, иначе устройство интерфейса lan, иначе br-lan.
rc_lan_devs() {
    _l="$(rc_get lan_devices)"
    if [ -z "$_l" ]; then
        _l="$(ubus -t 2 call network.interface.lan status 2>/dev/null | jsonfilter -e '@.l3_device' 2>/dev/null)"
    fi
    printf '%s' "${_l:-br-lan}"
}

# Занят ли перехват splify2 (его ReCheck): тогда эта служба не вмешивается.
rc_splify2_active() {
    if [ -f /etc/splify2/recheck.conf ] && grep -qx 'enabled=1' /etc/splify2/recheck.conf 2>/dev/null; then
        return 0
    fi
    nft list table inet splify2_recheck >/dev/null 2>&1
}

RECHECK_CONFLICT_MSG="Включён ReCheck в splify2 — два перехвата сразу не работают. Выключите один из них."

rc_state_path() {
    if [ "$(rc_get persist 0)" = 1 ]; then printf '%s' "$RECHECK_STATE_FLASH"; else printf '%s' "$RECHECK_STATE_TMP"; fi
}

rc_running() {
    _p="$(pidof steer-dpi-live 2>/dev/null)"
    [ -n "$_p" ] || return 1
    # Наш экземпляр — по очереди в командной строке.
    for _x in $_p; do
        tr '\000' '\n' < "/proc/$_x/cmdline" 2>/dev/null | grep -qx "$RECHECK_QUEUE" && return 0
    done
    return 1
}

# Таблица nftables. Первые 12 пакетов соединения из сети и 8 ответов — в очередь, у TCP дальше до
# 65-го и поздние FIN/RST — в наблюдение; пробы движка и их ответы — туда же. IPv4 и IPv6.
# Строка с %D% (адрес назначения) или %S% (источник) раскрывается в две: ip/private4 и ip6/private6.
# Без strict очередь пакетов с `bypass`: нет движка или очередь полна — пакет идёт дальше.
rc_nft() {  # WAN BYPASS LAN...
    _wan="$1"; _byp="$2"; shift 2
    _lan="$(printf '"%s", ' "$@" | sed 's/, $//')"
    cat <<NFT | awk '/%[DS]%/ {
        a = $0; b = $0
        gsub(/%D%/, "ip daddr != @private4", a); gsub(/%S%/, "ip saddr != @private4", a)
        gsub(/%D%/, "ip6 daddr != @private6", b); gsub(/%S%/, "ip6 saddr != @private6", b)
        print a; print b; next } { print }'
table inet $RECHECK_TABLE {
 set private4 { type ipv4_addr; flags interval; elements = { 0.0.0.0/8,10.0.0.0/8,100.64.0.0/10,127.0.0.0/8,169.254.0.0/16,172.16.0.0/12,192.168.0.0/16,198.18.0.0/15,224.0.0.0/3 }; }
 set private6 { type ipv6_addr; flags interval; elements = { ::/128,::1/128,::ffff:0:0/96,64:ff9b:1::/48,fc00::/7,fe80::/10,ff00::/8 }; }
 chain probe_route {
  type filter hook output priority -140; policy accept;
  meta mark & 0x1000 != 0 meta mark set meta mark | 0x40000000
 }
 chain generated {
  type filter hook output priority -403; policy accept;
  meta mark & 0xe0000000 == 0xe0000000 notrack
 }
 chain out {
  type filter hook postrouting priority 104; policy accept;
  meta mark & 0xe0000000 == 0xe0000000 return
  oifname "$_wan" meta mark & 0x1000 != 0 %D% meta l4proto { tcp, udp } ct mark set ct mark | 0x1000
  oifname "$_wan" meta mark & 0x1000 != 0 %D% meta l4proto { tcp, udp } ct original packets <= 12 counter queue $_byp to $RECHECK_QUEUE
  meta mark & 0x40000000 != 0 return
  iifname { $_lan } oifname "$_wan" %D% meta l4proto { tcp, udp } ct direction original ct original packets <= 12 counter queue $_byp to $RECHECK_QUEUE
 }
 chain incoming {
  type filter hook forward priority -5; policy accept;
  meta mark & 0x40000000 != 0 return
  iifname "$_wan" oifname { $_lan } %S% meta l4proto { tcp, udp } ct direction reply ct reply packets <= 8 counter queue $_byp to $RECHECK_QUEUE
 }
 chain local_reply {
  type filter hook input priority 0; policy accept;
  iifname "$_wan" ct mark & 0x1000 != 0 %S% meta l4proto { tcp, udp } ct reply packets <= 8 meta mark set meta mark | 0x1000 counter queue $_byp to $RECHECK_QUEUE
 }
 chain watch_out {
  type filter hook postrouting priority 105; policy accept;
  meta mark & 0xe0000000 == 0xe0000000 return
  meta mark & 0x1000 != 0 return
  ct mark & 0x1000 != 0 return
  meta mark & 0x40000000 != 0 return
  iifname { $_lan } oifname "$_wan" %D% meta l4proto tcp ct direction original ct original packets > 12 ct original packets <= 65 counter queue flags bypass to $RECHECK_WATCH
  iifname { $_lan } oifname "$_wan" %D% meta l4proto tcp ct direction original ct original packets > 65 tcp flags & (fin | rst) != 0 counter queue flags bypass to $RECHECK_WATCH
 }
 chain watch_in {
  type filter hook forward priority -4; policy accept;
  meta mark & 0x40000000 != 0 return
  iifname "$_wan" oifname { $_lan } %S% meta l4proto tcp ct direction reply ct reply packets > 8 ct reply packets <= 65 counter queue flags bypass to $RECHECK_WATCH
  iifname "$_wan" oifname { $_lan } %S% meta l4proto tcp ct direction reply ct reply packets > 65 tcp flags & (fin | rst) != 0 counter queue flags bypass to $RECHECK_WATCH
 }
}
NFT
}

rc_drop_table() {
    nft delete table inet "$RECHECK_TABLE" 2>/dev/null
    return 0
}

# Аргументы движка по настройкам, по одному в строке.
rc_args() {  # WAN-УСТРОЙСТВО
    set -- --queue "$RECHECK_QUEUE" --watch-queue "$RECHECK_WATCH" --skip-mark 0xe0000000 --probe-mark 0x1000 \
        --interface "$1" --state "$(rc_state_path)" --learn \
        --path-file "$RECHECK_RUN/$RECHECK_QUEUE.path" --pid-file "$RECHECK_RUN/$RECHECK_QUEUE.pid"
    set -- "$@" --preset-hours "$(rc_get preset_hours 6)"
    [ ! -f /etc/recheck/preset-domains.conf ] || set -- "$@" --preset-domains /etc/recheck/preset-domains.conf
    [ -r /etc/ssl/certs/ca-certificates.crt ] && set -- "$@" --ca /etc/ssl/certs/ca-certificates.crt
    [ "$(rc_get strict 0)" = 1 ] && set -- "$@" --strict
    for _k in cache family predict; do
        _n="$(rc_get "${_k}_limit" 0)"
        case "$_n" in ''|*[!0-9]*|0) ;; *) set -- "$@" "--$_k-limit" "$_n" ;; esac
    done
    _c=0
    for _r in $(rc_list probe_resource | head -4); do set -- "$@" --probe-resource "$_r"; _c=$((_c + 1)); done
    [ "$_c" -gt 0 ] && [ "$(rc_get watch_active 0)" = 1 ] && set -- "$@" --watch-active
    printf '%s\n' "$@"
}
