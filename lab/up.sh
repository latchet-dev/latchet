#!/usr/bin/env bash
# Start the lab topology, configure NAT on the routers and point each LAN node's
# default route at its router. Then run the topology scenario.
# Usage: lab/up.sh [--no-check]
set -euo pipefail
source "$(dirname "$0")/lib.sh"

check="${1:-}"
lab_build_image
read -ra services <<<"${LAB_SERVICES:-}"
enabled() {
    [[ ${#services[@]} == 0 || " ${services[*]} " == *" $1 "* ]]
}
if [[ ${LAB_PHASE:-} == scenario ]]; then
    # Compose starts independent services together even with a parallel
    # limit. Bound the number of runc processes waiting on the system bus.
    lab_compose up --no-start --remove-orphans "${services[@]}"
    lab_compose ps -aq "${services[@]}" | xargs -r -n 1 -P 4 docker start >/dev/null
else
    lab_compose up -d --remove-orphans "${services[@]}"
fi
lab_wait_ready

# Routers: default route out of the WAN side, then the NAT rules for their LAN.
for spec in "router_a port-preserving.nft ${LAB_NET_LAN_A}. ${LAB_NET_WAN}.10 ${LAB_NET_LAN_A}.20" \
            "router_b symmetric.nft ${LAB_NET_LAN_B}. ${LAB_NET_WAN}.11 ${LAB_NET_LAN_B}.20" \
            "router_c udp-blocked.nft ${LAB_NET_LAN_C}. ${LAB_NET_WAN}.12 ${LAB_NET_LAN_C}.20" \
            "router_d port-preserving.nft ${LAB_NET_LAN_D}. ${LAB_NET_WAN}.13 ${LAB_NET_LAN_D}.20" \
            "router_e symmetric.nft ${LAB_NET_LAN_E}. ${LAB_NET_WAN}.14 ${LAB_NET_LAN_E}.20" \
            "router_f udp-blocked.nft ${LAB_NET_LAN_F}. ${LAB_NET_WAN}.15 ${LAB_NET_LAN_F}.20"; do
    set -- $spec
    enabled "$1" || continue
    router="$1"; rules="$2"; lan_prefix="$3"; wan_ip="$4"; lan_host="$5"
    wan_if="$(lab_iface_for_addr "$router" "${LAB_NET_WAN}.")"
    lan_if="$(lab_iface_for_addr "$router" "$lan_prefix")"
    lan_cidr="${lan_prefix}0/24"
    lab_set_default_route "$router" "${LAB_NET_WAN}.1"
    lab_apply_nft "$router" "$rules" "$wan_if" "$lan_if" "$lan_cidr" "$wan_ip" "$lan_host"
done

# LAN nodes: send everything that is not on the LAN to the router.
for spec in "node_a ${LAB_NET_LAN_A}.10" "node_a2 ${LAB_NET_LAN_A}.10" \
            "node_b ${LAB_NET_LAN_B}.10" "node_b2 ${LAB_NET_LAN_B}.10" \
            "node_c ${LAB_NET_LAN_C}.10" "node_c2 ${LAB_NET_LAN_C}.10" \
            "node_d ${LAB_NET_LAN_D}.10" "node_e ${LAB_NET_LAN_E}.10" "node_f ${LAB_NET_LAN_F}.10"; do
    set -- $spec
    enabled "$1" || continue
    lab_set_default_route "$1" "$2"
done

# Restricted-network routers: the proxy-only egress filter needs the proxy
# address, and the TCP-443-only router is what single-port mode answers.
for spec in "router_g proxy-only.nft ${LAB_NET_LAN_G}. ${LAB_NET_WAN}.16 ${LAB_NET_LAN_G}.20" \
            "router_h tcp443-only.nft ${LAB_NET_LAN_H}. ${LAB_NET_WAN}.17 ${LAB_NET_LAN_H}.20" \
            "router_i link-local.nft ${LAB_NET_LAN_I}. ${LAB_NET_WAN}.18 ${LAB_NET_LAN_I}.20"; do
    set -- $spec
    enabled "$1" || continue
    router="$1"; rules="$2"; lan_prefix="$3"; wan_ip="$4"; lan_host="$5"
    wan_if="$(lab_iface_for_addr "$router" "${LAB_NET_WAN}.")"
    lan_if="$(lab_iface_for_addr "$router" "$lan_prefix")"
    lan_cidr="${lan_prefix}0/24"
    lab_set_default_route "$router" "${LAB_NET_WAN}.1"
    lab_apply_nft "$router" "$rules" "$wan_if" "$lan_if" "$lan_cidr" "$wan_ip" "$lan_host"
done

# NAT behaviour matrix routers. The carrier NAT is two routers in a row: the
# inner one masquerades the LAN onto a middle network and the outer one
# applies the symmetric mapping on the way to the WAN.
for spec in "router_j restricted-cone.nft ${LAB_NET_LAN_J}. ${LAB_NET_WAN}.50 ${LAB_NET_LAN_J}.20" \
            "router_k restricted-cone.nft ${LAB_NET_LAN_K}. ${LAB_NET_WAN}.51 ${LAB_NET_LAN_K}.20" \
            "router_l port-restricted-cone.nft ${LAB_NET_LAN_L}. ${LAB_NET_WAN}.52 ${LAB_NET_LAN_L}.20" \
            "router_m port-restricted-cone.nft ${LAB_NET_LAN_M}. ${LAB_NET_WAN}.53 ${LAB_NET_LAN_M}.20" \
            "router_p hairpin.nft ${LAB_NET_LAN_P}. ${LAB_NET_WAN}.54 ${LAB_NET_LAN_P}.20" \
            "router_n cgnat-outer.nft ${LAB_NET_MID_N}. ${LAB_NET_WAN}.55 ${LAB_NET_MID_N}.11" \
            "router_o cgnat-outer.nft ${LAB_NET_MID_O}. ${LAB_NET_WAN}.56 ${LAB_NET_MID_O}.11"; do
    set -- $spec
    enabled "$1" || continue
    router="$1"; rules="$2"; lan_prefix="$3"; wan_ip="$4"; lan_host="$5"
    wan_if="$(lab_iface_for_addr "$router" "${LAB_NET_WAN}.")"
    lan_if="$(lab_iface_for_addr "$router" "$lan_prefix")"
    lan_cidr="${lan_prefix}0/24"
    lab_set_default_route "$router" "${LAB_NET_WAN}.1"
    lab_apply_nft "$router" "$rules" "$wan_if" "$lan_if" "$lan_cidr" "$wan_ip" "$lan_host"
done
for spec in "router_ni ${LAB_NET_MID_N}. ${LAB_NET_LAN_N}. ${LAB_NET_MID_N}.10 ${LAB_NET_MID_N}.11 ${LAB_NET_LAN_N}.20" \
            "router_oi ${LAB_NET_MID_O}. ${LAB_NET_LAN_O}. ${LAB_NET_MID_O}.10 ${LAB_NET_MID_O}.11 ${LAB_NET_LAN_O}.20"; do
    set -- $spec
    enabled "$1" || continue
    router="$1"; mid_prefix="$2"; lan_prefix="$3"; outer="$4"; wan_ip="$5"; lan_host="$6"
    wan_if="$(lab_iface_for_addr "$router" "$mid_prefix")"
    lan_if="$(lab_iface_for_addr "$router" "$lan_prefix")"
    lab_set_default_route "$router" "$outer"
    lab_apply_nft "$router" port-restricted-cone.nft "$wan_if" "$lan_if" "${lan_prefix}0/24" "$wan_ip" "$lan_host"
done
for spec in "node_j ${LAB_NET_LAN_J}.10" "node_k ${LAB_NET_LAN_K}.10" "node_l ${LAB_NET_LAN_L}.10" "node_m ${LAB_NET_LAN_M}.10" \
            "node_p ${LAB_NET_LAN_P}.10" "node_p2 ${LAB_NET_LAN_P}.10" "node_n ${LAB_NET_LAN_N}.10" "node_o ${LAB_NET_LAN_O}.10" \
            "node_roam ${LAB_NET_LAN_L}.10"; do
    set -- $spec
    enabled "$1" || continue
    lab_set_default_route "$1" "$2"
done

# IPv6 routers: the WAN side is the dual-stack network, the LAN side is IPv6.
for spec in "router_v6 ${LAB_NET6_LAN_V6}::/64" "router_ds ${LAB_NET6_LAN_DS}::/64"; do
    set -- $spec
    enabled "$1" || continue
    router="$1"; lan6="$2"
    wan_if="$(lab_iface6_for_addr "$router" "${LAB_NET6_WAN}:")"
    lan_if="$(lab_iface6_for_addr "$router" "${lan6%%::*}")"
    # A host without IPv6 leaves the dual-stack routers unconfigured; the v0.1
    # scenarios never use them and must not fail because of them.
    if [ -n "$wan_if" ] && [ -n "$lan_if" ]; then
        lab_set_default_route6 "$router" "${LAB_NET6_WAN}::1"
        lab_apply_nft "$router" nat66.nft "$wan_if" "$lan_if" "" "" "" "$lan6"
    fi
done

# Dual-stack LAN node: the IPv4 side has a default route like every other LAN,
# the IPv6 side goes to its router's LAN address.
enabled node_ds && lab_set_default_route node_ds "${LAB_NET_LAN_DS}.10" || true
enabled node_ds && lab_set_default_route6 node_ds "${LAB_NET6_LAN_DS}::10" || true
enabled node_g && lab_set_default_route node_g "${LAB_NET_LAN_G}.10" || true
enabled node_h && lab_set_default_route node_h "${LAB_NET_LAN_H}.10" || true
# The IPv6-only node has no IPv4 address or route at all.
enabled node_v6 && lab_set_default_route6 node_v6 "${LAB_NET6_LAN_V6}::10" || true
if [ "$check" != "--no-check" ]; then
    bash "$LAB_DIR/scenarios/topology.sh"
fi
