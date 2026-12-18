<!-- source-sha256: 7ae9488685f8f026fb13df901c11455274d5095550475b679ee4b002a0db0409 -->
# Kubernetes operator

`latchet-k8s-operator` 把标准的 Kubernetes `Service` 映射为相互隔离的 Latchet 代理节点。每个副本对应一个非 root 的代理 `Deployment`，各自拥有独立的内存 Ed25519 身份、节点名和 Latchet IP。

访问规则仍然决定每条连接是否放行：operator 没有修改策略或批准访问的权限。在收紧过策略或初始无规则的网络里，管理员需要在控制面通过 `node:<名字>` 规则放行对应服务节点的流量。

## 凭据方式

* **自建开源服务端**：在控制服务器本机创建一把可重复使用的临时加入密钥，并存入 operator 所在命名空间的 `Secret`：

  ```sh
  latchet-server admin key create --reusable --ephemeral --tags k8s-svc
  ```

  每个代理 Pod 以只读方式挂载这把 `Secret`，加入后得到该密钥固定的标签。策略里按 `node:<名字>` 区分不同服务。签发加入密钥的入口仍只留在服务端本机管理套接字上。

* **托管云**。把 API 地址设为 `https://<host>/api`。组织所有者为一个网络签发只有 `keys:create` 权限的令牌，设置 `key_ephemeral_only: true`。用 `operator_namespace` 指定 Service 所在的命名空间，用 `operator_services` 列出共享服务名。Service 可以通过 `latchet.dev/tags` 申请 `key_allowed_tags` 里的标签。每个副本单独领取加入密钥。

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
| `latchet.dev/replicas` | 所有模式 | 填 `"1"` 到 `"8"`。每个副本各用一把密钥。缩容时填 "1" 可保留共享服务名和 0 号副本。省略注解时使用独立节点。 |

## 安全边界

* **副本隔离**。每个副本独占代理 `Deployment`、内存 Ed25519 私钥（不落盘也不写进 `Secret`）、`ServiceAccount`，以及仅通过 `resourceNames` 限定到自身状态 `ConfigMap` 的 `Role`。
* **最小权限 RBAC**：自建模式下 operator 不需要任何 `Secret` 读写权限，也不持有 `pods/exec`。
* **发布代理默认拒绝入站**：expose 与 LoadBalancer 代理只主动向外建连，均附带全拒绝入站 `NetworkPolicy`。

## 发布 3 个副本

如果独立节点已经占用 `web`，控制器会保留原代理。要沿用原名，先停止发布 Service，等旧节点退出。云端要先给 Operator 令牌授权 `web`，自托管可先用专属标签绑定，再发布多个副本。迁移期间服务会中断。要保持服务可用，可用另一个名称发布第二个 Service，等调用方验证连接成功后再停用原代理。

设置 `latchet.dev/replicas: "3"` 和 `latchet.dev/node-name: "web"`。等 `web-0`、`web-1` 和 `web-2` 加入后，在自托管服务端运行 `latchet-server admin name add web.latchet.internal --node web-0 --node web-1 --node web-2`。把域名后缀换成你的网络后缀。Pod 换密钥后，管理员要更新绑定。

要让新 Pod 自动加入服务，给这组代理单独签发带 `svc-web` 标签的加入密钥，用 `--tag svc-web` 绑定。其他服务不能共用这个标签。锁定网络从签名策略里的目标 `tag:svc-web` 和验证过的标签推导服务名 `web`。策略只给调用方放行服务端口。LoadBalancer 显示共享域名。调用方运行 `latchet status --json`，可在 `replicas` 里查看各目标最近选中的副本。
