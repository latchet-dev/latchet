#!/usr/bin/env bash
# Apply UDP-only tc netem, tbf and police impairment profiles on a lab router
# container, leaving TCP (control channel and TCP relay fallback) unshaped.
#
# Usage:
#   lab/transport-tc.sh apply <router> <profile> [wan|lan|both]
#   lab/transport-tc.sh clear <router> [wan|lan|both]
#   lab/transport-tc.sh status <router>
#   lab/transport-tc.sh schedule <router> [options]
#
# Profiles (applied strictly to IPv4/IPv6 UDP via u32 protocol 17 filter):
#   clean
#   fixed-loss[:pct[:delay_ms]]          (default 5%:20ms)
#   udp-ratelimit[:rate[:burst[:limit[:delay_ms]]]] (default 2mbit:16kb:100kb:20ms)
#                                        (shaper: queues up to `limit` bytes, then drops)
#   udp-police[:rate[:burst[:delay_ms]]]  (default 200mbit:4mb:20ms)
#                                        (token-bucket policer: drops above rate, never queues)
#   burst-loss[:p13[:p31[:delay_ms]]]    (default 2%:25%:20ms, Gilbert-Elliot gemodel)
#   congestion-good[:delay_ms]           (default 20ms)
#   congestion-bad[:rate[:loss[:delay_ms[:jitter_ms]]]] (default 1mbit:3%:60ms:15ms)
#
# Schedule options:
#   --side wan|lan|both          (default both)
#   --good-secs N                (default 420, i.e. 7 min good per 10 min window)
#   --bad-secs N                 (default 180, i.e. 3 min bad per 10 min window)
#   --cycles N                   (default 3)
#   --good-profile SPEC          (default congestion-good:20ms)
#   --bad-profile SPEC           (default congestion-bad:1mbit:3%:60ms:15ms)
#   --log FILE                   (optional JSONL phase transition log)
set -euo pipefail
source "$(dirname "$0")/lib.sh"

usage() {
    sed -n '2,29p' "$0"
    exit 2
}

router_ifaces() { # ROUTER SIDE -> prints interface names one per line
    local router="$1" side="$2"
    local wan_if lan_if
    wan_if="$(lab_iface_for_addr "$router" "${LAB_NET_WAN}.")"
    # A router has two non-lo interfaces: WAN and LAN (or mid-network).
    lan_if="$(lab_compose exec -T "$router" sh -c "ip -o -4 addr show | awk '\$2 != \"lo\" && \$2 != \"$wan_if\" {print \$2}'" | tr -d '\r' | head -1)"
    case "$side" in
        wan) [ -n "$wan_if" ] && printf '%s\n' "$wan_if" ;;
        lan) [ -n "$lan_if" ] && printf '%s\n' "$lan_if" ;;
        both)
            [ -n "$wan_if" ] && printf '%s\n' "$wan_if"
            [ -n "$lan_if" ] && printf '%s\n' "$lan_if"
            ;;
        *) echo "unknown side '$side' (expected wan|lan|both)" >&2; exit 2 ;;
    esac
}

clear_iface() {
    local router="$1" iface="$2"
    lab_compose exec -T "$router" sh -c "tc qdisc del dev '$iface' root >/dev/null 2>&1 || true"
}

setup_udp_band() {
    local router="$1" iface="$2"
    # priomap puts all unmatched traffic (TCP control, TCP fallback, ICMP) in
    # band 0 (classid 1:1) unshaped at highest priority so a UDP flood can never
    # starve TCP; UDP (protocol 17) is routed to band 2 (classid 1:3).
    lab_compose exec -T "$router" sh -c "
        set -e
        tc qdisc replace dev '$iface' root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
        tc filter replace dev '$iface' parent 1: protocol ip prio 1 u32 match ip protocol 17 0xff flowid 1:3
        tc filter replace dev '$iface' parent 1: protocol ipv6 prio 2 u32 match ip6 protocol 17 0xff flowid 1:3
    "
}

apply_profile_iface() {
    local router="$1" iface="$2" spec="$3"
    local name="${spec%%:*}"
    local rest=""
    [ "$name" != "$spec" ] && rest="${spec#*:}"
    clear_iface "$router" "$iface"
    case "$name" in
        clean)
            return 0
            ;;
        fixed-loss)
            IFS=':' read -r pct delay_ms _ <<<"$rest"
            pct="${pct:-5%}"
            delay_ms="${delay_ms:-20ms}"
            setup_udp_band "$router" "$iface"
            lab_compose exec -T "$router" tc qdisc replace dev "$iface" parent 1:3 handle 30: \
                netem delay "$delay_ms" loss random "$pct" limit 10000
            ;;
        udp-ratelimit)
            IFS=':' read -r rate burst limit delay_ms _ <<<"$rest"
            rate="${rate:-2mbit}"
            burst="${burst:-16kb}"
            limit="${limit:-100kb}"
            delay_ms="${delay_ms:-20ms}"
            setup_udp_band "$router" "$iface"
            # Delay first, then the shaper: a tbf with a child qdisc hands
            # its queue to the child and ignores its own limit, so under a
            # netem child the queue would be netem's 10,000 packets.
            lab_compose exec -T "$router" sh -c "
                set -e
                if [ '$delay_ms' != '0' ] && [ '$delay_ms' != '0ms' ]; then
                    tc qdisc replace dev '$iface' parent 1:3 handle 30: netem delay '$delay_ms' limit 10000
                    tc qdisc replace dev '$iface' parent 30:1 handle 300: tbf rate '$rate' burst '$burst' limit '$limit'
                else
                    tc qdisc replace dev '$iface' parent 1:3 handle 30: tbf rate '$rate' burst '$burst' limit '$limit'
                fi
            "
            ;;
        udp-police)
            IFS=':' read -r rate burst delay_ms _ <<<"$rest"
            rate="${rate:-200mbit}"
            burst="${burst:-4mb}"
            delay_ms="${delay_ms:-20ms}"
            # The police action sits on the UDP filters themselves, so UDP
            # above the rate is dropped before any queue.
            lab_compose exec -T "$router" sh -c "
                set -e
                tc qdisc replace dev '$iface' root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
                tc filter replace dev '$iface' parent 1: protocol ip prio 1 u32 match ip protocol 17 0xff \
                    action police rate '$rate' burst '$burst' conform-exceed drop flowid 1:3
                tc filter replace dev '$iface' parent 1: protocol ipv6 prio 2 u32 match ip6 protocol 17 0xff \
                    action police rate '$rate' burst '$burst' conform-exceed drop flowid 1:3
                tc qdisc replace dev '$iface' parent 1:3 handle 30: netem delay '$delay_ms' limit 100000
            "
            ;;
        burst-loss)
            IFS=':' read -r p13 p31 delay_ms _ <<<"$rest"
            p13="${p13:-2%}"
            p31="${p31:-25%}"
            delay_ms="${delay_ms:-20ms}"
            setup_udp_band "$router" "$iface"
            lab_compose exec -T "$router" tc qdisc replace dev "$iface" parent 1:3 handle 30: \
                netem delay "$delay_ms" loss gemodel "$p13" "$p31" 100% 0% limit 10000
            ;;
        congestion-good)
            IFS=':' read -r delay_ms _ <<<"$rest"
            delay_ms="${delay_ms:-20ms}"
            if [ "$delay_ms" = "0" ] || [ "$delay_ms" = "0ms" ]; then
                return 0
            fi
            setup_udp_band "$router" "$iface"
            lab_compose exec -T "$router" tc qdisc replace dev "$iface" parent 1:3 handle 30: \
                netem delay "$delay_ms" limit 10000
            ;;
        congestion-bad)
            IFS=':' read -r rate loss delay_ms jitter_ms _ <<<"$rest"
            rate="${rate:-1mbit}"
            loss="${loss:-3%}"
            delay_ms="${delay_ms:-60ms}"
            jitter_ms="${jitter_ms:-15ms}"
            setup_udp_band "$router" "$iface"
            # Delay and loss first, then the shaper (see udp-ratelimit).
            lab_compose exec -T "$router" sh -c "
                set -e
                tc qdisc replace dev '$iface' parent 1:3 handle 30: netem delay '$delay_ms' '$jitter_ms' loss random '$loss' limit 10000
                tc qdisc replace dev '$iface' parent 30:1 handle 300: tbf rate '$rate' burst 16kb limit 100kb
            "
            ;;
        *)
            echo "unknown profile '$spec'" >&2
            exit 2
            ;;
    esac
}

apply_router() {
    local router="$1" spec="$2" side="${3:-both}"
    local iface
    while IFS= read -r iface; do
        [ -n "$iface" ] && apply_profile_iface "$router" "$iface" "$spec"
    done < <(router_ifaces "$router" "$side")
}

cmd="${1:-}"
[ -n "$cmd" ] || usage
shift

case "$cmd" in
    apply)
        router="${1:?router required}"
        profile="${2:?profile required}"
        side="${3:-both}"
        apply_router "$router" "$profile" "$side"
        ;;
    clear)
        router="${1:?router required}"
        side="${2:-both}"
        apply_router "$router" clean "$side"
        ;;
    status)
        router="${1:?router required}"
        while IFS= read -r iface; do
            [ -n "$iface" ] || continue
            echo "=== $router:$iface ==="
            lab_compose exec -T "$router" sh -c "tc -s qdisc show dev '$iface'; tc filter show dev '$iface' parent 1:"
        done < <(router_ifaces "$router" both)
        ;;
    schedule)
        router="${1:?router required}"
        shift
        side="both"
        good_secs=420
        bad_secs=180
        cycles=3
        good_profile="congestion-good:20ms"
        bad_profile="congestion-bad:1mbit:3%:60ms:15ms"
        log_file=""
        while [ "$#" -gt 0 ]; do
            case "$1" in
                --side) side="$2"; shift 2 ;;
                --good-secs) good_secs="$2"; shift 2 ;;
                --bad-secs) bad_secs="$2"; shift 2 ;;
                --cycles) cycles="$2"; shift 2 ;;
                --good-profile) good_profile="$2"; shift 2 ;;
                --bad-profile) bad_profile="$2"; shift 2 ;;
                --log) log_file="$2"; shift 2 ;;
                *) echo "unknown option '$1'" >&2; exit 2 ;;
            esac
        done
        if [ -n "$log_file" ]; then
            mkdir -p "$(dirname "$log_file")"
        fi
        t0="$(date +%s)"
        log_phase() {
            local cyc="$1" phase="$2" prof="$3" now
            now="$(date +%s)"
            local row
            row="$(printf '{"ts_unix":%s,"t_s":%s,"router":"%s","cycle":%s,"phase":"%s","profile":"%s"}' \
                "$now" "$((now - t0))" "$router" "$cyc" "$phase" "$prof")"
            printf '%s\n' "$row"
            if [ -n "$log_file" ]; then
                printf '%s\n' "$row" >>"$log_file"
            fi
        }
        trap 'apply_router "$router" clean "$side" >/dev/null 2>&1 || true' EXIT
        for cyc in $(seq 1 "$cycles"); do
            apply_router "$router" "$good_profile" "$side"
            log_phase "$cyc" "good" "$good_profile"
            sleep "$good_secs"
            apply_router "$router" "$bad_profile" "$side"
            log_phase "$cyc" "bad" "$bad_profile"
            sleep "$bad_secs"
        done
        apply_router "$router" clean "$side"
        log_phase "$cycles" "clean" "clean"
        ;;
    *)
        usage
        ;;
esac
