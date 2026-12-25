#!/usr/bin/env bash
# Render packaging/kubernetes/latchet.yaml from packaging/helm/latchet.
#
# Usage:
#   scripts/render-k8s-manifest.sh          # overwrite packaging/kubernetes/latchet.yaml
#   scripts/render-k8s-manifest.sh --check  # exit 0 if packaging/kubernetes/latchet.yaml matches chart output
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
CHART="$ROOT/packaging/helm/latchet"
OUT="$ROOT/packaging/kubernetes/latchet.yaml"
HELM_IMAGE="${LATCHET_HELM_IMAGE:-alpine/helm:3.17.3}"

run_helm() {
    if command -v helm >/dev/null 2>&1; then
        helm "$@"
    elif command -v docker >/dev/null 2>&1; then
        docker run --rm -v "$ROOT:/work:ro" -w /work "$HELM_IMAGE" "$@"
    else
        echo "error: neither helm nor docker is available to render the chart" >&2
        return 1
    fi
}

render() {
    cat <<'EOF'
# Generated from packaging/helm/latchet by scripts/render-k8s-manifest.sh.
# Do not edit by hand; update the chart and re-run scripts/render-k8s-manifest.sh.
#
# One Latchet node in a Kubernetes cluster, in userspace mode without a TUN
# device, NET_ADMIN, root, or RBAC.
#
# Usage:
#   kubectl apply -f https://get.latchet.dev/k8s.yaml
#   printf '%s' "$LATCHET_JOIN" | kubectl -n latchet create secret generic latchet-join --from-file=LATCHET_JOIN=/dev/stdin
#
# The pod starts without the Secret and logs what is missing; it joins within a
# minute or two of the Secret appearing. The join key is read once on the first
# start. After that the node keeps its identity in the volume, so the Secret can
# be deleted. Edit ConfigMap latchet-config to expose cluster services or toggle
# the router role without restarting the pod.
EOF
    local chart_arg="$CHART"
    if ! command -v helm >/dev/null 2>&1; then
        chart_arg="packaging/helm/latchet"
    fi
    # Helm 4 inserts a blank line before each "---" separator while Helm 3 does
    # not; drop blank lines immediately preceding "---" so both versions render
    # identical manifests.
    run_helm template latchet "$chart_arg" \
        --namespace latchet \
        --set namespace.create=true \
        | sed '/^# Source:/d' \
        | awk '
            NR==1 && $0=="---" { next }
            $0=="" { blank = blank "\n"; next }
            $0=="---" { blank = ""; print; next }
            { if (blank != "") { printf "%s", blank; blank = "" } print }
        '
}

tmp="$(mktemp)"
trap 'rm -f "$tmp"' EXIT
render > "$tmp"

case "${1:-}" in
    --check)
        if ! diff -u "$OUT" "$tmp"; then
            echo "packaging/kubernetes/latchet.yaml is out of date; run scripts/render-k8s-manifest.sh" >&2
            exit 1
        fi
        echo "packaging/kubernetes/latchet.yaml matches packaging/helm/latchet"
        ;;
    "")
        mv "$tmp" "$OUT"
        chmod 0644 "$OUT"
        echo "rendered $OUT"
        ;;
    *)
        echo "usage: $0 [--check]" >&2
        exit 2
        ;;
esac
