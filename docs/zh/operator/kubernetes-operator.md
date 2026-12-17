<!-- source-sha256: 8dcf5f6a84bcf10f99ea13dfe4c3d8104dc738c61f87fad6b69246826c1b357d -->
# Kubernetes operator

`latchet-k8s-operator` 把标准的 Kubernetes `Service` 映射为相互隔离的 Latchet 代理节点。每个受管 `Service` 对应一个非 root 的代理 `Deployment`，各自拥有独立的内存 Ed25519 身份、节点名和 Latchet IP。

访问规则仍然决定每条连接是否放行：operator 没有修改策略或批准访问的权限。在收紧过策略或初始无规则的网络里，管理员需要在控制面通过 `node:<名字>` 规则放行对应服务节点的流量。

## 凭据方式

* **自建开源服务端**：在控制服务器本机创建一把可重复使用的临时加入密钥，并存入 operator 所在命名空间的 `Secret`：

  ```sh
  latchet-server admin key create --reusable --ephemeral --tags k8s-svc
  ```

  每个代理 Pod 以只读方式挂载这把 `Secret`，加入后得到该密钥固定的标签。策略里按 `node:<名字>` 区分不同服务。签发加入密钥的入口仍只留在服务端本机管理套接字上。

* **托管云（范围受限的 operator 令牌）**：operator 定义了 `CredentialProvider` HTTP JSON 接口（`POST /v1/operator/join-keys` 与 `DELETE /v1/operator/join-keys/{key_id}`），对应一把限定在单个网络和允许标签集合内的 API 令牌，不具备策略修改权限。`Service` 可以通过 `latchet.dev/tags` 申请该范围内的标签子集。云端接口在托管服务侧单独实现。

## 用 Helm 安装

先创建命名空间并通过标准输入写入加入密钥 `Secret`，再安装 Helm chart：

```sh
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
3. 把 `Service` 对应的 `Endpoints` 指向就绪的代理 Pod IP。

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
| `latchet.dev/replicas` | 所有模式 | 目前必须为 `"1"`，大于 1 会被拒绝，待 [Multi-replica services](../spec/multi-replica-services.md) 实现后支持 |

## 安全边界

* **按 Service 隔离**：每个 `Service` 独占代理 `Deployment`、内存 Ed25519 私钥（不落盘也不写进 `Secret`）、`ServiceAccount`，以及仅通过 `resourceNames` 限定到自身状态 `ConfigMap` 的 `Role`。
* **最小权限 RBAC**：自托管模式下，管理 Service 和 Connector 无须访问 Secret。开启注入后，算子只能读取应用命名空间的 `latchet-sidecar-join`，没有 `pods/exec` 权限。
* **发布代理默认拒绝入站**：expose 与 LoadBalancer 代理只主动向外建连，均附带全拒绝入站 `NetworkPolicy`。

## 自动注入 sidecar

在 Kubernetes 1.30 或更高版本中，选一个可信的应用命名空间。能在里面创建 Pod 的人也能使用加入密钥。请在自托管服务端单独创建一把可重复使用的临时节点加入密钥，只授予必要的标签。把密钥放入 `LATCHET_SIDECAR_JOIN`，再创建 Secret。

```sh
printf '%s' "$LATCHET_SIDECAR_JOIN" | kubectl -n default create secret generic latchet-sidecar-join --from-file=LATCHET_JOIN=/dev/stdin
helm upgrade latchet-operator packaging/helm/latchet-operator -n latchet-system --reset-then-reuse-values --set injection.namespace=default --set connectors.enabled=true
kubectl apply -f packaging/kubernetes/operator-examples/04-sidecar.yaml
```

只有新建且带有 `latchet.dev/inject: "true"` 注解的 Pod 才会注入 sidecar。请选择长期运行的 Linux Pod，使用独立的网络和进程命名空间。示例在 `pod-web-default` 上发布 TCP 端口 80，并把回环地址的 15432 端口转发到 `k8s-a:15432`。在 `latchet.dev/publish` 中填写端口，在 `latchet.dev/forward` 中填写 `本机端口=节点名:目标端口`，多项用英文逗号隔开。管理员需要在策略中逐项放行。缺少加入密钥时，算子会跳过注入。Kubernetes 在注入后检查配额，额外容器会占用应用所需资源。命名空间设有 ResourceQuota、LimitRange 或 Pod 设有整体资源预算时，算子会跳过注入，请改用独立的 Service 代理。sidecar 固定请求 25m CPU 和 32Mi 内存，内存上限为 256Mi。Helm 的代理资源配置只用于独立代理和路由节点。请预留容器名 `latchet` 和卷名 `latchet-state`。

算子启动时在内存中生成 TLS 私钥和证书，每天轮换。准入请求最多等 2 秒，注入失败时照常创建 Pod。算子恢复后，查看 Pod 有没有 `InjectionSkipped` 事件。修复注解或 webhook 后重新创建 Pod。算子检查前就已删除的 Pod 收不到事件。

## 用 Connector 提供路由

升级旧版 Helm 发布前，先应用 Chart 中的 `crds/connectors.yaml`。在算子所在命名空间应用 `packaging/kubernetes/operator-examples/05-connector.yaml`。在 `spec.cidrs` 中填写 Pod、Service 或集群能访问的外部 IPv4 网段。示例使用 k3s 的 Service 网段。路由节点 `cluster-router` 只接受网段内的 IP 地址，即使管理策略允许更大的范围也一样。

管理员把下面的规则加入服务端策略的 `routes` 数组，就能允许一个来源访问指定 Service。请把示例 IP 换成实际的 ClusterIP。

```json
{"name":"web","via":"node:cluster-router","targets":["10.43.1.10/32"],"ports":["tcp:80"],"src":["node:k8s-a"]}
```

算子无法应用入站策略时会把路由节点副本数降到 0。删除 Connector 后，Kubernetes 会清理路由节点的 Deployment 和拒绝入站连接的 NetworkPolicy。删除应用 Pod 会停止 sidecar。两种节点正常退出时都会注销。请管理员移除闲置的路由。两项功能目前使用自托管密钥，托管云需要按 Pod 和路由节点签发权限受限的临时加入密钥。
