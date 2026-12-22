# Latchet Helm Chart

Runs one Latchet node inside a Kubernetes cluster in userspace mode without root
privileges, a TUN device, `NET_ADMIN`, or shell commands.

## Install

```sh
helm install latchet oci://ghcr.io/latchet-dev/charts/latchet \
  --version 0.2.4 --namespace latchet --create-namespace
printf '%s' "$LATCHET_JOIN" | kubectl -n latchet create secret generic latchet-join \
  --from-file=LATCHET_JOIN=/dev/stdin
```

Passing `--from-file=LATCHET_JOIN=/dev/stdin` keeps the join key out of shell
arguments and process listings. To declare exposed cluster services or enable
the router role without overwriting list entries across upgrades, place the
settings in `values.yaml` and pass `-f values.yaml`:

```yaml
config:
  router: true
  expose:
    - "8080 --target web.shop.svc.cluster.local:80"
```

```sh
helm upgrade --install latchet oci://ghcr.io/latchet-dev/charts/latchet \
  --version 0.2.4 --namespace latchet --create-namespace -f values.yaml
```

Changes to the `ConfigMap` (`node.conf`) are picked up by the running pod
without restarting it.

## State storage modes

* `state.mode=statefulset` (default): runs a `StatefulSet` with a `100Mi`
  PersistentVolumeClaim, `automountServiceAccountToken: false`, and zero RBAC.
* `state.mode=secret`: runs a `Deployment` (`strategy: Recreate`) with an
  in-memory `emptyDir` and stores the node state files in one pre-created
  `Secret`, guarded by a `Role` restricted via `resourceNames` to that Secret
  alone (`verbs: [get, patch]`).

```sh
helm install latchet oci://ghcr.io/latchet-dev/charts/latchet \
  --version 0.2.4 --namespace latchet --create-namespace \
  --set state.mode=secret
```

## Key values

| Value | Default | Description |
|---|---|---|
| `image.repository` | `ghcr.io/latchet-dev/latchet` | Container image repository |
| `image.tag` | `Chart.appVersion` (`0.2.4`) | Container image tag |
| `nodeName` | `""` | Optional requested node name (`LATCHET_NAME`) |
| `joinSecret.name` | `latchet-join` | Secret holding the initial join key |
| `state.mode` | `statefulset` | `statefulset` (PVC, zero RBAC) or `secret` (Deployment + single-Secret Role) |
| `state.secretName` | `""` (`<fullname>-state`) | Secret name (and `Role` `resourceNames` entry) in `secret` mode; the per-release `Role`/`RoleBinding` stay named `<fullname>-state` so separate releases never collide |
| `state.storageSize` | `100Mi` | PVC size in `statefulset` mode |
| `config.router` | `null` | Set `true` or `false` to declare router consent |
| `config.expose` | `[]` | List of exposed services in CLI syntax (`8080 --target svc:80`) |
| `config.forward` | `[]` | List of local forwards in CLI syntax (`15432 db:5432`) |
| `probes.enabled` | `true` | Shell-less `latchet status --live` / `--ready` probes |

## Rendering the standalone manifest

`packaging/kubernetes/latchet.yaml` is rendered from this chart:

```sh
scripts/render-k8s-manifest.sh
scripts/render-k8s-manifest.sh --check
```
