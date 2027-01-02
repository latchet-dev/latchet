<!-- source-sha256: 9c5070457de0d4d750b2a39286ddc703500889d23b47247e738de7207da7bcff -->
# Kubernetes operator

`latchet-k8s-operator` 把标准的 Kubernetes `Service` 映射为相互隔离的 Latchet 代理节点。每个副本对应一个非 root 的代理 `Deployment`，各自拥有独立的内存 Ed25519 身份、节点名和 Latchet IP。

访问规则仍然决定每条连接是否放行：operator 没有修改策略或批准访问的权限。在收紧过策略或初始无规则的网络里，管理员需要在 **访问**页用 `node:<名字>` 规则放行对应服务节点的流量。

## 凭据方式

Operator 用你在 <https://app.latchet.dev> 的网络凭据接入节点，两种选一种：

| | 加入密钥 | Operator 令牌 |
|---|---|---|
| 在哪里创建 | **加入密钥**页，**新建密钥** | **API 令牌**页，**新建令牌**（要组织所有者） |
| 能用在 | Service、[sidecar](#给-pod-加-latchet-sidecar) 和 [Connector](#用-connector-提供集群网段) | Service、[sidecar](#给-pod-加-latchet-sidecar) 和 [Connector](#用-connector-提供集群网段) |
| 标签 | 所有节点的标签相同 | 每个 Service 用 `latchet.dev/tags` 各自申请；sidecar 用 `injection.tags` 申请 |
| 有效期 | 最长 90 天。到期前把 Secret 换成新密钥，否则重启的 Pod 无法加入。 | 为每个 Service 副本、Connector 和 sidecar 命名空间自动签发并续期短期密钥。Operator 令牌本身也会过期，必须在到期前轮换对应 Secret，否则 Operator 无法签发或续期密钥。 |

创建加入密钥时，展开**高级：节点有效期与选项**，打开**仅限临时节点**，**使用次数**选**不限次数**，**密钥有效期**选 **90 天**，**标签**填 `k8s-svc`。规则里按 `node:<名字>` 区分不同服务。

创建 Operator 令牌时，点**新建令牌**，预设选 **Kubernetes Operator**，再填 Service（以及注入 sidecar 的 Pod）所在的命名空间、可以申请的标签和多个副本共用的名称。创建后，面板会给出填好令牌的安装命令。用 API 创建时，它是只有 `keys:create` 权限、只限一个网络的令牌，要设置 `key_ephemeral_only: true`、`operator_namespace`、`key_allowed_tags` 和 `operator_services`。要让同一个 Operator 令牌同时用于 Connector 或 Pod sidecar，创建或轮换令牌时需显式设置 `operator_connectors: ["cluster-router"]`（列出允许的 Connector 名称）或 `operator_allow_sidecars: true`；仅用于 Service 的令牌默认拒绝为 Connector 和 sidecar 签发密钥。Operator 令牌本身也会过期：请在过期前轮换令牌并更新 `latchet-operator-cloud-token`。Operator 每次请求都会重新读取挂载的令牌文件，更新 Secret 无需重启 Operator。在面板或 API 中轮换令牌会转移其有效密钥，正在运行的应用 Pod 会保持连接。随后 Operator 用新密钥重启代理和路由节点：同一名称下的多个副本逐个重启；只有一个代理的 Service 和 Connector，在新 Pod 加入前无法访问。更换代理镜像时同样处理。如果旧令牌是被撤销或直接替换而非轮换（或 sidecar 加入密钥被撤销），请在 `latchet-sidecar-join` 更新后重建正在运行的应用 Pod，让它们拿到新密钥。

## 用 Helm 安装

`clusterName` 要填同一网络内其他集群没有用过的名字，用加入密钥和用 Operator 令牌都一样。两个同名集群发布同名的 Service 或 Connector 时，会不断把对方的节点移除。

### 用加入密钥

在 Bash 或 zsh 里运行第一行，粘贴加入密钥，按回车。再运行剩下的命令。

```sh
read -rs LATCHET_JOIN
kubectl create namespace latchet-system
printf '%s' "$LATCHET_JOIN" | kubectl -n latchet-system create secret generic latchet-operator-join \
  --from-file=LATCHET_JOIN=/dev/stdin
helm install latchet-operator oci://ghcr.io/latchet-dev/charts/latchet-operator \
  --namespace latchet-system \
  --set clusterName=prod
```

### 用 Operator 令牌

运行第一行后，粘贴 Operator 令牌，按回车。再运行剩下的命令。

```sh
read -rs LATCHET_OPERATOR_TOKEN
kubectl create namespace latchet-system
printf '%s' "$LATCHET_OPERATOR_TOKEN" | kubectl -n latchet-system create secret generic latchet-operator-cloud-token \
  --from-file=LATCHET_OPERATOR_TOKEN=/dev/stdin
helm install latchet-operator oci://ghcr.io/latchet-dev/charts/latchet-operator \
  --namespace latchet-system --set clusterName=prod \
  --set cloud.enabled=true --set cloud.apiUrl=https://app.latchet.dev/api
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

现成的清单（需要示例应用时已一并带上）：

```sh
kubectl apply -f https://raw.githubusercontent.com/latchet-dev/latchet/main/packaging/kubernetes/operator-examples/01-expose-service.yaml
```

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

现成的清单（需要示例应用时已一并带上）：

```sh
kubectl apply -f https://raw.githubusercontent.com/latchet-dev/latchet/main/packaging/kubernetes/operator-examples/02-loadbalancer-service.yaml
```

代理注册并拿到 `network map` 后，会把公开状态（不含私钥）写进各自的状态 `ConfigMap`。operator 读取后把私有域名和 Latchet IP 写回 `status.loadBalancer.ingress`：

```sh
kubectl -n default get svc hello-lb -o jsonpath='{.status.loadBalancer.ingress}'
```

## 3. 让集群里的 Pod 访问私网节点

创建一个不带 `spec.selector` 的 `Service`，把 `latchet.dev/target` 设为 `<节点>:<端口>`（多端口 1:1 转发时只写 `<节点>`）。如果你在手动维护同名 `Endpoints`，等准备好切换时再删除它，operator 会接手。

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

现成的清单（需要示例应用时已一并带上）：

```sh
kubectl apply -f https://raw.githubusercontent.com/latchet-dev/latchet/main/packaging/kubernetes/operator-examples/03-egress-private-node.yaml
```

对于这类出向 `Service`，operator 会完成三件事：

1. 启动独立代理 `Deployment`，把本地转发端口显式绑定到该 Pod 自己的 IP（由 `status.podIP` 注入 `LATCHET_FORWARD_BIND`，拒绝 `0.0.0.0`）。低于 `1024` 的服务端口会自动映射到非特权容器端口，Pod 继续以非 root 运行并移除全部 Linux capabilities。
2. 创建 `NetworkPolicy`，只放行该 `Service` 所在命名空间内（以及设置了 `latchet.dev/allow-from` 时匹配标签的）Pod 访问声明的代理端口。
3. 代理 Pod 收到 `network map` 并监听所有配置端口后，operator 把 `Service` 的 `Endpoints` 指向代理 Pod。UDP 转发会等目标节点出现在 `network map` 里再开始监听。

网络策略允许 `node:private-db-default` 访问 `db:5432` 后，集群内获得放行的 Pod 访问 `private-db.default.svc.cluster.local:5432` 就能连到远端节点。

## 出问题时

配置有误、节点名被占用，或者代理起不来（比如缺加入密钥的 Secret、密钥被拒绝）时，Operator 会在对应的 `Service` 或 `Connector` 上记一条 Warning 事件：

```sh
kubectl -n default describe service hello-web
kubectl -n latchet-system describe connector cluster-router
```

## 注解参考

| 注解 | 适用范围 | 含义 |
|---|---|---|
| `latchet.dev/expose` | ClusterIP、NodePort | 设为 `"true"` 把该 Service 发布到私网 |
| `latchet.dev/target` | 无 selector 的 Service | 把集群流量转发到私网里的 `<节点>:<端口>`（或 `<节点>`） |
| `latchet.dev/node-name` | 所有模式 | 覆盖默认的 `<service>-<namespace>` 节点名 |
| `latchet.dev/proxy-protocol` | Expose、LoadBalancer | 设为 `"true"` 时给 TCP 目标流量加上 PROXY protocol v2 头 |
| `latchet.dev/allow-from` | 出向（`target`） | 逗号分隔的 `key=value` Pod 标签，用于收窄出向 `NetworkPolicy` 来源 |
| `latchet.dev/tags` | 用 Operator 令牌时 | 在令牌允许范围内申请的标签，用加入密钥时忽略 |
| `latchet.dev/replicas` | 所有模式 | 填 `"1"` 到 `"8"`。每个副本各用一把密钥。缩容时填 "1" 可保留共享服务名和 0 号副本。省略注解时使用独立节点。 |

## 安全边界

* **副本隔离**。每个副本独占代理 `Deployment`、内存 Ed25519 私钥（不落盘也不写进 `Secret`）、`ServiceAccount`，以及仅通过 `resourceNames` 限定到自身状态 `ConfigMap` 的 `Role`。
* **最小权限 Operator RBAC**：用加入密钥时，Operator 管理 Service 和 Connector 无需读写 Secret，开启 sidecar 注入后仅需在应用命名空间里 `get` `latchet-sidecar-join`。用 Operator 令牌时，应用命名空间里的 Secret 写入权限仍通过 `resourceNames` 严格限定在 `latchet-sidecar-join`。Operator 没有 `pods/exec` 权限。
* **发布代理默认拒绝入站**：expose 与 LoadBalancer 代理只主动向外建连，均附带全拒绝入站 `NetworkPolicy`。
* **谁能发布**：能在被监听的命名空间里创建或修改 `Service` 的人，可以用任何空闲的节点名发布。如果规则里写了某个节点名，又信不过这些人，就把规则改成按标签写，或者设置 `watchNamespace`，让 Operator 只看一个命名空间。
* **不能发布 ExternalName 类型的 Service**：否则代理会替写这个 `Service` 的人去连别的命名空间或主机。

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

* **用 Operator 令牌：** 在令牌的 `operator_services` 里加上 `web`，新副本会自动用上这个名称。
* **用加入密钥：** 打开 **DNS**页，添加自定义名称 `web.<后缀>`。如果只有这组副本使用标签 `svc-web`，就填在**目标标签**里，Pod 重启后名称会自动指向新副本。如果其他服务也用同一把密钥，改在**目标节点**里填 `web-0, web-1, web-2`，Pod 重启后要重新填一次。锁定的网络用签名策略里的目标 `tag:svc-web` 绑定名称。

如果已经有一个单独的节点在用 `web`，Operator 不会动它。先停止发布那个 Service，或者用新名称发布副本，再把调用方切过去。要缩到一个副本，把值设成 `"1"`，不要删掉注解，这样名称会保留。

## 给 Pod 加 Latchet sidecar

需要 Kubernetes 1.30 或更高版本。选一个应用命名空间。能在里面创建 Pod 的人都能用到它的加入密钥。

* **用 Operator 令牌：** 创建令牌时把 `operator_namespace` 设为该应用命名空间、开启 `operator_allow_sidecars: true`，并把 sidecar 需要的标签加入 `key_allowed_tags`。同时设置明确且唯一的 `clusterName`（不能用默认值 `default`），升级 chart 时加上 `--set clusterName=<集群名> --set injection.namespace=<命名空间> --set 'injection.tags={k8s-sidecar}'`，避免同一网络上的两个集群互相续期对方的 sidecar 密钥，并让访问规则能按标签匹配注入的 sidecar。Operator 会自动在该命名空间签发并轮换 `latchet-sidecar-join` 并撤销旧密钥；请记得在到期前轮换 `latchet-operator-cloud-token` 中的 Operator 令牌本身。密钥泄露时，先在**加入密钥**页撤销它，再删除 `latchet-sidecar-join`，Operator 会换一把新的。删除 Secret 后，Operator 拿到新密钥时也会撤销旧密钥。
* **用加入密钥：** 照第一把的设置再建一把，只带这些 Pod 需要的标签，比如 `k8s-sidecar`，在开启 `injection.namespace` 前存入 `latchet-sidecar-join`：

运行下一行，粘贴刚创建的密钥，按回车。再运行剩下的命令。

```sh
read -rs LATCHET_SIDECAR_JOIN
printf '%s' "$LATCHET_SIDECAR_JOIN" | kubectl -n default create secret generic latchet-sidecar-join --from-file=LATCHET_JOIN=/dev/stdin
helm upgrade latchet-operator oci://ghcr.io/latchet-dev/charts/latchet-operator -n latchet-system --reuse-values --set injection.namespace=default
kubectl -n latchet-system rollout status deploy/latchet-operator
kubectl apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: web
  namespace: default
  annotations:
    latchet.dev/inject: "true"
    latchet.dev/publish: "80"
    latchet.dev/forward: "15432=k8s-a:15432"
spec:
  automountServiceAccountToken: false
  containers:
    - name: web
      image: nginx:1.30.7-alpine
EOF
```

带 `latchet.dev/inject: "true"` 的新 Pod 会多一个 `latchet` 容器：

* `latchet.dev/publish: "80"` 在节点 `pod-<pod>-<命名空间>` 上发布 80 端口。
* `latchet.dev/forward: "15432=k8s-a:15432"` 让应用通过 `127.0.0.1:15432` 访问 `k8s-a:15432`。

每条连接仍要有访问规则放行。注入的 sidecar 必须按标签（例如 `tag:k8s-sidecar`）写访问规则，不能按节点名写：sidecar Pod 每次重启都会获得新身份，绑定到节点名的规则不会跟着新 Pod 生效。

要让一个 Pod 离开网络，删除这个 Pod。只在面板里移除它的节点，sidecar 几秒后会重新加入。要让整个命名空间的 Pod 都不能加入，在**加入密钥**页撤销 sidecar 的密钥；用 Operator 令牌时先关掉注入，否则 Operator 下次续期时会换一把新的。

Operator 停机时，Pod 照常创建，只是没有 sidecar。Operator 恢复后会给这些 Pod 加一条 `InjectionSkipped` 事件，重建 Pod 就能加上 sidecar。如果 `latchet-sidecar-join` 中的加入密钥被拒绝（例如密钥被撤销或 Operator 令牌被替换），Operator 会在对应 Pod 上记录 `SidecarKeyRefused` Warning 事件（如果轮换失败，也会在命名空间上记录 `SidecarKeyError` 事件），说明原因以及处理方式。命名空间设了 ResourceQuota 或 LimitRange，或者 Pod 设了 Pod 级资源时，Pod 也会不带 sidecar 创建，并收到同样的事件，因为多出的容器可能让 Pod 起不来。这时改用带 `latchet.dev/expose` 的 Service。

## 用 Connector 提供集群网段

Connector 会运行一个路由节点，把集群能访问的 IPv4 网段（比如 Service 网段）提供给私网。支持[加入密钥](#用加入密钥)或设置了 `operator_connectors: ["cluster-router"]` 的 [Operator 令牌](#用-operator-令牌)（后者会为每个获批的 Connector 单独签发、续期并撤销临时 Secret；令牌模式下请设置非 `default` 的 `clusterName`）：

```sh
helm upgrade latchet-operator oci://ghcr.io/latchet-dev/charts/latchet-operator -n latchet-system --reuse-values --set connectors.enabled=true
kubectl -n latchet-system rollout status deploy/latchet-operator
kubectl apply -f - <<'EOF'
apiVersion: latchet.dev/v1alpha1
kind: Connector
metadata:
  name: cluster-router
  namespace: latchet-system
spec:
  cidrs: ["10.43.0.0/16"]
EOF
```

示例以节点 `cluster-router` 提供 `10.43.0.0/16`。管理员批准路由之前，什么都访问不到。在策略的 `routes` 里加下面这条，`k8s-a` 就能访问一个 Service 的 80 端口：

```json
{"name":"web","via":"node:cluster-router","targets":["10.43.1.10/32"],"ports":["tcp:80"],"src":["node:k8s-a"]}
```

路由节点只转发到它提供的网段内的地址，即使路由写得更宽也一样。删除 Connector 会移除路由节点，策略里对应的路由也要一并删掉。升级已有的 release 时，先应用 chart 里的 `crds/connectors.yaml`。

## 卸载

先删掉 Operator 运行的东西，再删 Operator。只执行 `helm uninstall` 的话，代理和路由节点会继续运行，集群服务仍然能从私网访问，`kubectl delete service` 也会卡在 `latchet.dev/finalizer` 上。

1. 删除 Connector：

   ```sh
   kubectl -n latchet-system delete connectors.latchet.dev --all
   ```

2. 找出 Operator 管理的 Service：

   ```sh
   kubectl get services -A -o custom-columns=NAMESPACE:.metadata.namespace,NAME:.metadata.name,FINALIZERS:.metadata.finalizers | grep latchet.dev/finalizer
   ```

3. 删掉这些 Service，或者保留它们、停止发布。停止发布就是去掉注解：

   ```sh
   kubectl -n <namespace> annotate service <name> latchet.dev/expose- latchet.dev/target-
   ```

   `loadBalancerClass: latchet.dev/lb` 的 Service 要改成别的类型：

   ```sh
   kubectl -n <namespace> patch service <name> -p '{"spec":{"type":"ClusterIP"}}'
   ```

4. 等到只剩 Operator 自己的 Pod，再卸载：

   ```sh
   kubectl -n latchet-system get pods
   ```

   ```sh
   helm uninstall latchet-operator -n latchet-system
   ```

注入过 sidecar 的 Pod 要重建后才会去掉 sidecar。如果已经先卸掉了 Operator，重新安装一次，再按上面的步骤做。

### 会留下什么

`helm uninstall` 之后下面这些还在，不需要的自己删：

```sh
kubectl delete crd connectors.latchet.dev
kubectl -n latchet-system delete secret latchet-operator-join --ignore-not-found
kubectl -n latchet-system delete secret latchet-operator-cloud-token --ignore-not-found
kubectl -n default delete secret latchet-sidecar-join --ignore-not-found
kubectl delete namespace latchet-system
```

删掉 Secret 并不会撤销里面的密钥，而这些加入密钥可以重复使用。到 **加入密钥**页撤销。

代理节点在 Pod 停止时会退出网络。如果列表里还有，到 **节点**页删除。

## 自建服务器

在你自己的服务器上，[用加入密钥](#用加入密钥)安装 Operator。密钥在服务器上创建，面板里的操作换成这些命令：

```sh
latchet-server --data /var/lib/latchet admin key create --reusable --ephemeral --tags k8s-svc
latchet-server --data /var/lib/latchet admin name add web.latchet.internal --tag svc-web
latchet-server --data /var/lib/latchet admin key list
latchet-server --data /var/lib/latchet admin key revoke <id>
latchet-server --data /var/lib/latchet admin node remove <node-name>
```

要把名称绑定到节点，用 `--node web-0 --node web-1 --node web-2` 代替 `--tag svc-web`。Pod 重启后重新绑定前，先运行 `admin name remove web.latchet.internal`。
