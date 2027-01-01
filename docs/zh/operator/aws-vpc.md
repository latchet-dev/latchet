<!-- source-sha256: 6c2bb1936b2f45ab27545243d5fa1e83f2da347c4791c0709d126895d7f46988 -->
# 接入 AWS VPC

在 VPC 里放一个小的 Latchet 节点，其他节点就能访问那里的私有地址，比如 RDS 数据库或内部 API。这个节点叫路由节点。它不开任何入站端口，VPC 也不会暴露到公网。只有你批准的策略路由允许时，节点才能访问 VPC 里的地址。

[`packaging/terraform/aws-router`](https://github.com/latchet-dev/latchet/tree/main/packaging/terraform/aws-router) 里的 Terraform 模块会创建路由节点，几分钟就能做完。

## 开始前

- 一个 AWS 账号、AWS CLI 和 Terraform 1.5 或更新版本。
- VPC 里一个能出站访问互联网的子网。用 NAT 网关后面的私有子网，或者用公有子网并设 `assign_public_ip = true`（所需出站端口见[防火墙端口与 NAT 穿透](../reference/firewall-ports.md)）。
- 一个 Latchet 网络，以及创建加入密钥和批准策略的权限。
- 给可以使用 VPC 的节点打一个标签，比如 `engineers`。下面的路由会用到它。

## 1. 把加入密钥存进 Secrets Manager

在 <https://app.latchet.dev> 对应网络的 **加入密钥**页创建加入密钥。选可以多次使用的密钥，这样路由节点被替换后还能重新加入。

按提示粘贴密钥，再存起来。密钥不会进入 shell 历史和进程参数。

```sh
read -rs LATCHET_JOIN
printf '%s' "$LATCHET_JOIN" | aws secretsmanager create-secret \
  --name latchet-join --secret-string file:///dev/stdin
unset LATCHET_JOIN
```

记下命令输出的 `ARN`。

## 2. 应用模块

```hcl
module "latchet_router" {
  source = "github.com/latchet-dev/latchet//packaging/terraform/aws-router"

  vpc_id              = "vpc-0123456789abcdef0"
  subnet_ids          = ["subnet-0123456789abcdef0"]
  join_key_secret_arn = "arn:aws:secretsmanager:eu-west-1:111122223333:secret:latchet-join-AbCdEf"
  name                = "vpc-router"
}

output "router_security_group_id" {
  value = module.latchet_router.security_group_id
}
```

```sh
terraform init
terraform apply
```

实例会安装 Latchet，从 secret 读取密钥，以开启路由角色的方式加入网络，并且不开任何入站端口。一两分钟后，它会以 `vpc-router` 出现在面板的**节点**里。模块 README 说明了[密钥如何受到保护](https://github.com/latchet-dev/latchet/tree/main/packaging/terraform/aws-router#how-the-join-key-stays-protected)。

## 3. 批准路由

只开启路由角色什么都不会放开。在面板里打开**访问**，点**新增路由**：

| 字段 | 填什么 |
|---|---|
| 谁 | `tag:engineers` |
| 经哪台路由器节点 | `vpc-router` |
| 目标网段或公网 | VPC 的地址段，比如 `10.0.12.0/24`，或只写要共享的主机 |
| 端口 | `tcp:5432` |

点**预览变更**，看过差异后点**批准并应用**。新增路由会放宽权限，审批页会标出来。之后策略文档的 `routes` 里会有这一项：

```json
{"name": "route-vpc-router", "via": "node:vpc-router",
 "targets": ["10.0.12.0/24"], "ports": ["tcp:5432"], "src": ["tag:engineers"]}
```

每个字段的含义见[部署路由节点](../reference/recipe-router.md#write-the-route)。

## 4. 在目标服务上放行路由节点

路由节点从 VPC 内部访问你的服务，所以服务的安全组要接受它。加一条入站规则，来源写路由节点的安全组，端口写服务的端口：

```sh
aws ec2 authorize-security-group-ingress \
  --group-id sg-0aaaaaaaaaaaaaaaa \
  --protocol tcp --port 5432 \
  --source-group "$(terraform output -raw router_security_group_id)"
```

这里的 `sg-0aaaaaaaaaaaaaaaa` 是数据库的安全组。路径上的网络 ACL 和其他防火墙也要放行路由节点。

## 5. 使用

先确认节点看到了路由，并且路由节点已开启：

```sh
latchet routes
```

**TUN 节点。** IP 和 CIDR 目标会变成系统路由，普通程序直接用地址：

```sh
psql -h 10.0.12.34 -U app mydb
```

`targets` 里的主机名，只有节点以 `--tun --dns` 运行时才会在本机解析。见 [TUN、DNS 与声明式节点配置](node-networking.md)。

**SDK。** 先写路由节点，再写目标和端口：

```python
db = await node.dial_via("vpc-router", "10.0.12.34", 5432)
```

各语言 SDK 的调用相同，见[使用路由](../reference/recipe-router.md#use-a-route)。

**本机端口。** 一条命令在本机打开一个端口：

```sh
latchet forward add 15432 --via vpc-router 10.0.12.34:5432
psql -h 127.0.0.1 -p 15432 -U app mydb
```

请求的目标匹配某条路由时，[本地代理](local-proxy.md)也会经路由节点转发。

## 两个路由节点

只有一个路由节点时，它一停，后面的服务就都访问不到。设 `router_count = 2`，并给出两个不同可用区的子网。两个节点分别叫 `vpc-router-1` 和 `vpc-router-2`。在路由里把两个都写上，优先用的放前面：

```json
"via": ["node:vpc-router-1", "node:vpc-router-2"]
```

在面板里，把它们填进**经哪台路由器节点**，用逗号分隔。第一个掉线时，新连接会走第二个；恢复后再切回来。使用这条路由的节点要装支持备用路由的版本，旧版本只用第一个。见[同一个网络放两个路由节点](../reference/recipe-router.md#two-routers-for-one-network)。

## 排查问题

| 现象 | 原因 | 处理 |
|---|---|---|
| `latchet routes` 没有列出这条路由 | 提案没有应用，或节点不在 `src` 里 | 应用提案。到**节点**页检查节点的标签。 |
| 拨号返回 `policy_denied` | 没有路由覆盖这个节点的这个目标和端口 | 把目标或端口加进路由。 |
| `port_not_published`，或 `latchet routes` 显示 "router not enabled on the node" | 路由角色没开 | 在实例上运行 `sudo latchet set router on`。 |
| 拨号卡住，或在路由节点处失败 | 服务的安全组没有放行路由节点的安全组 | 做第 4 步。 |
| **节点**页里没有路由节点 | 实例不能访问互联网，或读不到 secret | 检查子网通往 NAT 网关或互联网网关的路由。查看实例上的 `/var/log/cloud-init-output.log`。 |
| 私有托管区里的主机名失败 | 见下 | |

主机名由路由节点自己解析，用的是实例的解析器。在 VPC 里它就是 Amazon 提供的解析器，所以关联到该 VPC 的私有托管区能在那里解析。名字要匹配 `targets` 里的某一项，例如 `*.eu-west-1.rds.amazonaws.com`。在你自己的机器上，路由的主机名只有 TUN 模式加 `--dns` 才会解析。否则用 SDK、`latchet forward add --via` 或本地代理，它们都会把名字交给路由节点。路由节点解析不了的名字就用不了。

要移除路由节点，运行 `terraform destroy`，再到**节点**页删除这个节点并删除路由。

## 使用 Latchet Terraform Provider 声明式配置

如果想在同一个 Terraform 或 OpenTofu 配置里同时管理 Latchet 网络、加入密钥、策略路由和 AWS 路由节点，不用再到网页控制台手动操作，可以把 [`latchet` Terraform Provider](https://github.com/latchet-dev/latchet/tree/main/packaging/terraform/terraform-provider-latchet) 和 `aws-router` 模块配合使用。

先把 `LATCHET_API_TOKEN` 设为带有 `read`、`networks:manage`、`keys:create` 和 `policy:write` 权限范围的组织访问令牌，再应用下面的配置：

```hcl
terraform {
  required_version = ">= 1.5"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
    latchet = {
      source  = "latchet-dev/latchet"
      version = "~> 0.1"
    }
  }
}

provider "latchet" {
  # 从环境变量读取 LATCHET_API_TOKEN 和可选的 LATCHET_API_BASE_URL。
  org_id = "org-0123456789abcdef"
}

resource "latchet_network" "prod" {
  name = "prod"
}

resource "latchet_join_key" "vpc_router" {
  network_id       = latchet_network.prod.id
  label            = "aws-vpc-router"
  reusable         = true
  tags             = ["router", "aws"]
  expires_in_hours = 720
}

resource "aws_secretsmanager_secret" "latchet_join" {
  name = "latchet-join-prod"
}

resource "aws_secretsmanager_secret_version" "latchet_join" {
  secret_id     = aws_secretsmanager_secret.latchet_join.id
  secret_string = latchet_join_key.vpc_router.key
}

module "latchet_router" {
  source = "github.com/latchet-dev/latchet//packaging/terraform/aws-router"

  vpc_id              = "vpc-0123456789abcdef0"
  subnet_ids          = ["subnet-0123456789abcdef0"]
  join_key_secret_arn = aws_secretsmanager_secret.latchet_join.arn
  name                = "vpc-router"

  depends_on = [aws_secretsmanager_secret_version.latchet_join]
}

resource "latchet_policy" "prod" {
  network_id = latchet_network.prod.id
  policy = jsonencode({
    version = 1
    rules   = []
    routes = [
      {
        name    = "route-vpc-router"
        via     = "node:vpc-router"
        targets = ["10.0.12.0/24"]
        ports   = ["tcp:5432"]
        src     = ["tag:engineers"]
      }
    ]
  })
}

output "router_security_group_id" {
  value = module.latchet_router.security_group_id
}
```

`latchet_join_key.vpc_router.key` 标记为敏感字段，且接口只在创建时返回一次，Terraform 状态文件应保持加密。运行 `terraform destroy` 会一并移除 AWS 路由节点、secret、策略、加入密钥和网络。

## 自建服务器

在你自己的服务器上用 `latchet-server --data /var/lib/latchet admin key create --reusable` 创建加入密钥，并把路由写进策略文件再应用。见[运维 Latchet 控制服务器](server.md)。
