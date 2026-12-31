<!-- source-sha256: 7d338ffc5ebe1c4996c5c49b56dc1662a5c6a92c650c25f60c461492948d855e -->
# 在 Kubernetes 里运行 Latchet 节点

在集群里以非 root 身份运行 Latchet 节点，不需要虚拟网卡或 `NET_ADMIN` 权限。通过 Helm values 或 `ConfigMap` 声明配置。

如果需要按注解或 `LoadBalancer`（`loadBalancerClass: latchet.dev/lb`）自动发布多个 Kubernetes `Service`，或者让集群里的 Pod 访问私网节点，看 [Kubernetes operator](kubernetes-operator.md)。

开始前先在 <https://app.latchet.dev> 对应网络的 **加入密钥**页创建加入密钥，并导出为 `LATCHET_JOIN`。

## 选哪种做法

按谁要访问谁来选对应写法：

- **把集群里的服务提供给其他节点**：部署下面的 Helm chart 或清单，在 `values.yaml` 的 `config.expose`（或 `latchet-config` `ConfigMap` 的 `expose <port> --target <svc>.<ns>.svc.cluster.local:<port>`）里声明要发布的端口。
- **让集群里的 Pod 访问其他私网节点**：在同一个 Pod 里以 sidecar 容器运行 Latchet，通过 `forward <port> <node>:<port>`（或 `LATCHET_FORWARD`）转发到 `127.0.0.1`，或直接在应用镜像里集成 SDK。
- **转发集群或 VPC 子网路由**：在 `values.yaml` 里设 `config.router: true`（或在 `latchet-config` 里写 `router on`），让节点按策略放行的路由转发流量。
- **两者都要**：在同一份配置里同时声明 `expose` 和 `forward`（sidecar 模式）或 `router`。
## 用 Helm 安装（推荐）

```sh
helm install latchet oci://ghcr.io/latchet-dev/charts/latchet \
  --namespace latchet --create-namespace
printf '%s' "$LATCHET_JOIN" | kubectl -n latchet create secret generic latchet-join \
  --from-file=LATCHET_JOIN=/dev/stdin
```

加上 `--version <版本>` 可以锁定 chart 版本。从标准输入读取 `LATCHET_JOIN` 可以避免密钥进入 shell 历史和进程参数。

要声明开放服务或路由器，把配置写进 `values.yaml` 并用 `-f` 传入：

```yaml
config:
  router: true
  expose:
    - "8080 --target web.shop.svc.cluster.local:80"
```

```sh
helm upgrade --install latchet oci://ghcr.io/latchet-dev/charts/latchet \
  --namespace latchet --create-namespace -f values.yaml
```

## 用独立清单安装

```sh
kubectl apply -f https://get.latchet.dev/k8s.yaml
printf '%s' "$LATCHET_JOIN" | kubectl -n latchet create secret generic latchet-join \
  --from-file=LATCHET_JOIN=/dev/stdin
```

Pod 会立刻启动。在 `latchet-join` Secret 创建之前，它会输出缺密钥提示（`kubectl -n latchet logs latchet-0`）并等待。创建 Secret 一两分钟后节点自动入网。

节点把身份保存在 `100 Mi` 持久卷里。Pod 被删或重建后会以同一个身份恢复，首次注册完成后可以删除 `latchet-join` Secret。

离线集群或私有镜像仓库可以覆盖 Helm 里的 `image.repository` / `image.tag`（或 `k8s.yaml` 中的 `image:`）。

## 声明开放服务与路由器

修改 `latchet-config` `ConfigMap`（或运行 `helm upgrade`）声明要开放的集群服务、本地转发或路由器开关：

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: latchet-config
  namespace: latchet
data:
  node.conf: |
    expose 8080 --target web.shop.svc.cluster.local:80
    expose 5353 --udp --target 10.43.0.10:53
    router on
```

`--target` 接受 Kubernetes Service DNS 名称和端口。节点在每条新 TCP 连接上重新解析域名，Service IP 变化时仍可连通。

修改 `ConfigMap` 后不需要重启 Pod 就会自动生效；出现语法错误时会记录日志并忽略，已有端口保持在线。

策略放行后，其他节点通过 `<节点名>.<后缀>:8080` 访问开放的端口。

## 可选：把状态存在 Kubernetes Secret（Deployment 模式）

如果集群没有 `StorageClass`，或者想用不带 PVC 的 `Deployment`，把 `state.mode` 设为 `secret`：

```sh
helm install latchet oci://ghcr.io/latchet-dev/charts/latchet \
  --namespace latchet --create-namespace \
  --set state.mode=secret
```

Secret 模式下：

* 工作负载是 `Deployment`（`strategy: Recreate`），`/var/lib/latchet` 使用内存 `emptyDir`。
* Chart 会创建一个 `Secret`（`latchet-state`）和一个通过 `resourceNames: [latchet-state]` 限权、仅含 `[get, patch]` 的 `Role`。
* Pod 重启或重建时，新 Pod 从该 Secret 恢复身份（`node.key`、`state.json`、`node-config.json`），以同一个节点重新入网。

## 就绪与存活探针

* **存活探针**（`latchet --state-dir /var/lib/latchet/node status --live`）：守护进程响应且未失败或停止时退出码为 `0`（包括首次等待 `latchet-join` Secret 期间）。
* **就绪探针**（`latchet --state-dir /var/lib/latchet/node status --ready`）：节点入网并收到 network map 后退出码才为 `0`。

用 `kubectl` 检查状态：

```sh
kubectl -n latchet get pods
kubectl -n latchet logs -l app.kubernetes.io/name=latchet
```

## 卸载

`helm uninstall` 会停掉节点，但保留它的身份：卷声明 `state-latchet-0`，Secret 模式下是 Secret `latchet-state`。重新安装会沿用它，以同一个节点回来。加入密钥的 Secret 和命名空间也还在。要全部删掉：

```sh
helm uninstall latchet -n latchet
kubectl -n latchet delete pvc state-latchet-0 --ignore-not-found
kubectl -n latchet delete secret latchet-join latchet-state --ignore-not-found
kubectl delete namespace latchet
```

用独立清单装的，下面这一条命令就全删了，**命名空间、存着节点身份的卷和命名空间里的所有 Secret 都会一起删掉**：

```sh
kubectl delete -f https://get.latchet.dev/k8s.yaml
```

服务端上的节点记录还在。到 **节点**页删除它。可重复使用的加入密钥到 **加入密钥**页撤销。

## 自建服务器

在你自己的服务器上，用这些命令创建和撤销密钥、删除节点：

```sh
latchet-server --data /var/lib/latchet admin key create
latchet-server --data /var/lib/latchet admin key revoke <id>
latchet-server --data /var/lib/latchet admin node remove <node-name>
```
