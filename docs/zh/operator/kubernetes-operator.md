<!-- source-sha256: 14d3760d6ac01c3f7b39137aaf3871ca3d350d98477b57f961db3af81bbac1c6 -->
# Kubernetes operator

`latchet-k8s-operator` 把标准的 Kubernetes `Service` 映射为相互隔离的 Latchet 代理节点。每个副本对应一个非 root 的代理 `Deployment`，各自拥有独立的内存 Ed25519 身份、节点名和 Latchet IP。

访问规则仍然决定每条连接是否放行：operator 没有修改策略或批准访问的权限。在收紧过策略或初始无规则的网络里，管理员需要在控制面通过 `node:<名字>` 规则放行对应服务节点的流量。

## 凭据方式

* **自建开源服务端**：在控制服务器本机创建一把可重复使用的临时加入密钥，并存入 operator 所在命名空间的 `Secret`：

  ```sh
  latchet-server --data /var/lib/latchet admin key create --reusable --ephemeral --tags k8s-svc
  ```

  每个代理 Pod 以只读方式挂载这把 `Secret`，加入后得到该密钥固定的标签。策略里按 `node:<名字>` 区分不同服务。签发加入密钥的入口仍只留在服务端本机管理套接字上。

* **托管云**。把 API 地址设为 `https://<host>/api`。组织所有者为一个网络签发只有 `keys:create` 权限的令牌，设置 `key_ephemeral_only: true`。用 `operator_namespace` 指定 Service 所在的命名空间，用 `operator_services` 列出共享服务名。Service 可以通过 `latchet.dev/tags` 申请 `key_allowed_tags` 里的标签。每个副本单独领取加入密钥。

## 用 Helm 安装

### 托管云

在 Bash 或 zsh 里运行第一行，粘贴组织所有者签发的令牌，按回车。再运行剩下的命令。

```sh
read -rs LATCHET_OPERATOR_TOKEN
kubectl create namespace latchet-system
printf '%s' "$LATCHET_OPERATOR_TOKEN" | kubectl -n latchet-system create secret generic latchet-operator-cloud-token \
  --from-file=LATCHET_OPERATOR_TOKEN=/dev/stdin
helm install latchet-operator oci://ghcr.io/latchet-dev/charts/latchet-operator \
  --namespace latchet-system --set clusterName=prod \
  --set cloud.enabled=true --set cloud.apiUrl=https://app.latchet.dev/api
```

### 自建服务器

运行第一行后，粘贴上面创建的加入密钥，按回车。再运行剩下的命令。

```sh
read -rs LATCHET_JOIN
kubectl create namespace latchet-system
printf '%s' "$LATCHET_JOIN" | kubectl -n latchet-system create secret generic latchet-operator-join \
  --from-file=LATCHET_JOIN=/dev/stdin
helm install latchet-operator oci://ghcr.io/latchet-dev/charts/latchet-operator \
  --namespace latchet-system \
  --set clusterName=prod
```

加上 `--version <版本>` 可以锁定 chart 版本。如果只想监听单个命名空间，设置 `--set watchNamespace=<命名空间>`，RBAC 会自动缩窄为命名空间级 `Role`。

## 1. 通过注解发布 Service

给任意 `ClusterIP` 或 `NodePort` 类型的 `Service` 加上 `latchet.dev/expose: "true"`。默认节点名为 `<service>-<namespace>`，可用 `latchet.dev/node-name` 改名。

```yaml
apiVersion: v1
kind: Service
metadata:
  name: hello-web
  namespace: default
  annotations:
    latchet.dev/expose: "true"
spec:
  type: ClusterIP
  selector:
    app: hello-web
  ports:
    - name: http
      port: 80
      targetPort: 80
      protocol: TCP
```

可直接应用的示例见 `packaging/kubernetes/operator-examples/01-expose-service.yaml`。

删除 `Service` 或去掉注解后，operator 会删除对应代理 `Deployment`。代理以 `--ephemeral` 配合临时加入密钥运行，收到终止信号时发送 `logout`，控制面随即删除该节点。operator 会保留 `latchet.dev/finalizer` 直到代理 Pod 退出，避免网络里留下失效节点。

## 2. 通过 LoadBalancer 发布并回写状态

把 `Service` 设为 `type: LoadBalancer` 且 `loadBalancerClass: latchet.dev/lb`。未指定或指定了其他 `loadBalancerClass` 的 `Service` 不会被 operator 改动。

```yaml
apiVersion: v1
kind: Service
metadata:
  name: hello-lb
  namespace: default
  annotations:
    latchet.dev/node-name: "hello-lb"
spec:
  type: LoadBalancer
  loadBalancerClass: latchet.dev/lb
  selector:
    app: hello-lb
  ports:
    - name: http
      port: 80
      targetPort: 80
      protocol: TCP
```

可直接应用的示例见 `packaging/kubernetes/operator-examples/02-loadbalancer-service.yaml`。

代理注册并拿到 `network map` 后，会把公开状态（不含私钥）写进各自的状态 `ConfigMap`。operator 读取后把私有域名和 Latchet IP 写回 `status.loadBalancer.ingress`：

```sh
kubectl -n default get svc hello-lb -o jsonpath='{.status.loadBalancer.ingress}'
```

## 3. 让集群里的 Pod 访问私网节点

创建一个不带 `spec.selector` 的 `Service`，把 `latchet.dev/target` 设为 `<节点>:<端口>`（多端口 1:1 转发时只写 `<节点>`）。去掉 `spec.selector` 后由 operator 维护该 `Service` 的 `Endpoints`。

```yaml
apiVersion: v1
kind: Service
metadata:
  name: private-db
  namespace: default
  annotations:
    latchet.dev/target: "db:5432"
    latchet.dev/allow-from: "app=backend"
spec:
  type: ClusterIP
  ports:
    - name: postgres
      port: 5432
      protocol: TCP
```

可直接应用的示例见 `packaging/kubernetes/operator-examples/03-egress-private-node.yaml`。

对于这类出向 `Service`，operator 会完成三件事：

1. 启动独立代理 `Deployment`，把本地转发端口显式绑定到该 Pod 自己的 IP（由 `status.podIP` 注入 `LATCHET_FORWARD_BIND`，拒绝 `0.0.0.0`）。低于 `1024` 的服务端口会自动映射到非特权容器端口，Pod 继续以非 root 运行并移除全部 Linux capabilities。
2. 创建 `NetworkPolicy`，只放行该 `Service` 所在命名空间内（以及设置了 `latchet.dev/allow-from` 时匹配标签的）Pod 访问声明的代理端口。
3. 代理 Pod 收到 `network map` 并监听所有配置端口后，operator 把 `Service` 的 `Endpoints` 指向代理 Pod。UDP 转发会等目标节点出现在 `network map` 里再开始监听。

网络策略允许 `node:private-db-default` 访问 `db:5432` 后，集群内获得放行的 Pod 访问 `private-db.default.svc.cluster.local:5432` 就能连到远端节点。

## 注解参考

| 注解 | 适用范围 | 含义 |
|---|---|---|
| `latchet.dev/expose` | ClusterIP、NodePort | 设为 `"true"` 把该 Service 发布到私网 |
| `latchet.dev/target` | 无 selector 的 Service | 把集群流量转发到私网里的 `<节点>:<端口>`（或 `<节点>`） |
| `latchet.dev/node-name` | 所有模式 | 覆盖默认的 `<service>-<namespace>` 节点名 |
| `latchet.dev/proxy-protocol` | Expose、LoadBalancer | 设为 `"true"` 时给 TCP 目标流量加上 PROXY protocol v2 头 |
| `latchet.dev/allow-from` | 出向（`target`） | 逗号分隔的 `key=value` Pod 标签，用于收窄出向 `NetworkPolicy` 来源 |
| `latchet.dev/tags` | 托管云模式 | 在 operator 令牌允许范围内申请的标签，静态加入密钥模式下忽略 |
| `latchet.dev/replicas` | 所有模式 | 填 `"1"` 到 `"8"`。每个副本各用一把密钥。缩容时填 "1" 可保留共享服务名和 0 号副本。省略注解时使用独立节点。 |

## 安全边界

* **副本隔离**。每个副本独占代理 `Deployment`、内存 Ed25519 私钥（不落盘也不写进 `Secret`）、`ServiceAccount`，以及仅通过 `resourceNames` 限定到自身状态 `ConfigMap` 的 `Role`。
* 自建模式下，Operator 管理 Service 和 Connector 时无需读写 Secret。开启 sidecar 注入后，Operator 需要读取应用命名空间里的 `latchet-sidecar-join`。Operator 没有 `pods/exec` 权限。
* **发布代理默认拒绝入站**：expose 与 LoadBalancer 代理只主动向外建连，均附带全拒绝入站 `NetworkPolicy`。

## 用一个名称运行多个副本

在 Service 上设置节点名和副本数（1 到 8）：

```yaml
metadata:
  annotations:
    latchet.dev/expose: "true"
    latchet.dev/node-name: "web"
    latchet.dev/replicas: "3"
```

Operator 会启动 `web-0`、`web-1` 和 `web-2`，每个副本用自己的密钥。调用方连接 `web.<后缀>`。每个新连接都会分给一个在线且被允许访问的副本，停掉其中一个，新连接照常建立。在调用方运行 `latchet status --json`，`replicas` 里是最近一次选中的副本。

名称 `web` 要指向这些副本：

* **托管云：** 在 Operator 令牌的 `operator_services` 里加上 `web`，新副本会自动用上这个名称。
* **自建服务器**。如果只有这组副本使用标签 `svc-web`，可以按标签绑定。Pod 重启后，名称会自动指向新副本。

  ```sh
  latchet-server --data /var/lib/latchet admin name add web.latchet.internal --tag svc-web
  ```

  如果其他服务也用同一把密钥，改用 `--node web-0 --node web-1 --node web-2` 代替 `--tag svc-web`。Pod 重启后，先运行 `latchet-server --data /var/lib/latchet admin name remove web.latchet.internal`，再按节点名重新绑定。锁定的网络用签名策略里的目标 `tag:svc-web` 绑定名称。

如果已经有一个单独的节点在用 `web`，Operator 不会动它。先停止发布那个 Service，或者用新名称发布副本，再把调用方切过去。要缩到一个副本，把值设成 `"1"`，不要删掉注解，这样名称会保留。

## 给 Pod 加 Latchet sidecar

需要 Kubernetes 1.30 或更高版本和自托管服务端。选一个应用命名空间。能在里面创建 Pod 的人都能用到它的加入密钥，所以单独建一把密钥，只带这些 Pod 需要的标签：

```sh
latchet-server --data /var/lib/latchet admin key create --reusable --ephemeral --tags k8s-sidecar
```

运行下一行，粘贴刚创建的密钥，按回车。再运行剩下的命令。

```sh
read -rs LATCHET_SIDECAR_JOIN
printf '%s' "$LATCHET_SIDECAR_JOIN" | kubectl -n default create secret generic latchet-sidecar-join --from-file=LATCHET_JOIN=/dev/stdin
helm upgrade latchet-operator oci://ghcr.io/latchet-dev/charts/latchet-operator -n latchet-system --reuse-values --set injection.namespace=default
kubectl apply -f packaging/kubernetes/operator-examples/04-sidecar.yaml
```

带 `latchet.dev/inject: "true"` 的新 Pod 会多一个 `latchet` 容器：

* `latchet.dev/publish: "80"` 在节点 `pod-<pod>-<命名空间>` 上发布 80 端口。
* `latchet.dev/forward: "15432=k8s-a:15432"` 让应用通过 `127.0.0.1:15432` 访问 `k8s-a:15432`。

每条连接仍要在管理侧策略里放行。

Operator 停机时，Pod 照常创建，只是没有 sidecar。Operator 恢复后会给这些 Pod 加一条 `InjectionSkipped` 事件，重建 Pod 就能加上 sidecar。命名空间设了 ResourceQuota 或 LimitRange，或者 Pod 设了 Pod 级资源时，Pod 也会不带 sidecar 创建，并收到同样的事件，因为多出的容器可能让 Pod 起不来。这时改用带 `latchet.dev/expose` 的 Service。

## 用 Connector 提供集群网段

Connector 会运行一个路由节点，把集群能访问的 IPv4 网段（比如 Service 网段）提供给私网。它用 Operator 的加入密钥加入，所以需要自托管服务端：

```sh
helm upgrade latchet-operator oci://ghcr.io/latchet-dev/charts/latchet-operator -n latchet-system --reuse-values --set connectors.enabled=true
kubectl apply -f packaging/kubernetes/operator-examples/05-connector.yaml
```

示例以节点 `cluster-router` 提供 `10.43.0.0/16`。管理员批准路由之前，什么都访问不到。在服务端策略的 `routes` 里加下面这条，`k8s-a` 就能访问一个 Service 的 80 端口：

```json
{"name":"web","via":"node:cluster-router","targets":["10.43.1.10/32"],"ports":["tcp:80"],"src":["node:k8s-a"]}
```

路由节点只转发到它提供的网段内的地址，即使路由写得更宽也一样。删除 Connector 会移除路由节点，策略里对应的路由也要一并删掉。升级已有的 release 时，先应用 chart 里的 `crds/connectors.yaml`。
