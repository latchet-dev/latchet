# Connect an AWS VPC

Put one small Latchet node inside your VPC and other nodes can reach private
addresses there, such as an RDS database or an internal API. The node is called
a router. It opens no inbound port, and the VPC stays closed to the internet. A
node reaches a VPC address only when a policy route you approved allows it.

The Terraform module in
[`packaging/terraform/aws-router`](https://github.com/latchet-dev/latchet/tree/main/packaging/terraform/aws-router)
creates the router. It takes a few minutes.

## Before you start

- An AWS account, the AWS CLI, and Terraform 1.5 or newer.
- A subnet in the VPC with outbound internet access. Use a private subnet behind
  a NAT gateway, or a public subnet and `assign_public_ip = true` (see
  [Firewall ports and NAT traversal](../reference/firewall-ports.md) for the
  required outbound ports).
- A Latchet network, and permission to create join keys and approve policy.
- A tag on the nodes that may use the VPC, such as `engineers`. The route below
  names it.

## 1. Store a join key in Secrets Manager

Create a join key on the **Join keys** tab of your network at
<https://app.latchet.dev>. Choose a key that can be used more than once, so that
a replaced router can join again.

Paste the key when prompted, then store it. The key stays out of shell history
and process arguments.

```sh
read -rs LATCHET_JOIN
printf '%s' "$LATCHET_JOIN" | aws secretsmanager create-secret \
  --name latchet-join --secret-string file:///dev/stdin
unset LATCHET_JOIN
```

Note the `ARN` that the command prints.

## 2. Apply the module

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

The instance installs Latchet, reads the key from the secret, joins your network
with the router role on, and keeps no inbound port open. After a minute or two
it appears under **Nodes** in the panel as `vpc-router`. The module README
explains [how the key is protected](https://github.com/latchet-dev/latchet/tree/main/packaging/terraform/aws-router#how-the-join-key-stays-protected).

## 3. Approve a route

The router role alone opens nothing. In the panel, open **Access** and choose
**Add route**:

| Field | Value |
|---|---|
| Who | `tag:engineers` |
| Through router node | `vpc-router` |
| Destination subnet or internet | The VPC range, such as `10.0.12.0/24`, or only the hosts you want to share |
| On ports | `tcp:5432` |

Choose **Preview change**, read the diff, then choose **Approve and apply**. A
new route widens access, so the review marks it. The policy document then holds
this entry under `routes`:

```json
{"name": "route-vpc-router", "via": "node:vpc-router",
 "targets": ["10.0.12.0/24"], "ports": ["tcp:5432"], "src": ["tag:engineers"]}
```

[Deploy a router node](../reference/recipe-router.md#write-the-route) explains
every field.

## 4. Allow the router on the target service

The router reaches your service from inside the VPC, so the service's security
group must accept it. Add an inbound rule that names the router's security group
as the source, with the service's port:

```sh
aws ec2 authorize-security-group-ingress \
  --group-id sg-0aaaaaaaaaaaaaaaa \
  --protocol tcp --port 5432 \
  --source-group "$(terraform output -raw router_security_group_id)"
```

Here `sg-0aaaaaaaaaaaaaaaa` is the security group of the database. Network ACLs
and other firewalls in the path need to allow the router too.

## 5. Use it

Check that the node sees the route and the router is on:

```sh
latchet routes
```

**TUN node.** IP and CIDR targets become system routes, so ordinary programs
use the address:

```sh
psql -h 10.0.12.34 -U app mydb
```

Host names in `targets` resolve on this machine only when the node runs with
`--tun --dns`. See [TUN, DNS and declarative node config](node-networking.md).

**SDK.** Name the router, then the target and port:

```python
db = await node.dial_via("vpc-router", "10.0.12.34", 5432)
```

Every SDK has the same call. See
[Use a route](../reference/recipe-router.md#use-a-route).

**Local port.** One command opens a port on this machine:

```sh
latchet forward add 15432 --via vpc-router 10.0.12.34:5432
psql -h 127.0.0.1 -p 15432 -U app mydb
```

The [local proxy](local-proxy.md) also sends a request through the router when
its target matches a route.

## Two routers

One router is a single point of failure. Set `router_count = 2` and give two
subnets in different availability zones. The routers are named `vpc-router-1`
and `vpc-router-2`. Name both in the route, the preferred one first:

```json
"via": ["node:vpc-router-1", "node:vpc-router-2"]
```

In the panel, write them in **Through router node**, separated by a comma. New
connections move to the second router when the first goes down, and return when
it is back. Nodes that use the route need a release with standby routers; older
ones use the first router only. See
[Two routers for one network](../reference/recipe-router.md#two-routers-for-one-network).

## Fix a problem

| Symptom | Cause | Fix |
|---|---|---|
| `latchet routes` does not list the route | The proposal is not applied, or the node is not in `src` | Apply the proposal. Check the tags of the node under **Nodes**. |
| `policy_denied` on a dial | No route covers that target and port for this node | Add the target or port to the route. |
| `port_not_published`, or `latchet routes` says "router not enabled on the node" | The router role is off | On the instance, run `sudo latchet set router on`. |
| The dial hangs or fails at the router | The service's security group does not allow the router's | Do step 4. |
| The router is missing under **Nodes** | The instance cannot reach the internet, or cannot read the secret | Check the subnet's route to a NAT gateway or internet gateway. Read `/var/log/cloud-init-output.log` on the instance. |
| A host name from a private hosted zone fails | See below | |

The router looks up host names itself, with the resolver of the instance. In a
VPC that is the Amazon-provided resolver, so private hosted zones attached to
the VPC resolve there. The name must match an entry in `targets`, for example
`*.eu-west-1.rds.amazonaws.com`. On your own machine, a routed host name resolves only in TUN
mode with `--dns`. Otherwise use the SDK, `latchet forward add --via`, or the
local proxy, all of which send the name to the router. A name that the router
cannot resolve does not work.

To remove the router, run `terraform destroy`, then remove the node under
**Nodes** and delete the route.

## Declarative setup with the Latchet Terraform provider

To manage the Latchet network, join key, policy route, and AWS router in one
Terraform or OpenTofu configuration without manual steps in the web panel, pair
the [`latchet` Terraform provider](https://github.com/latchet-dev/latchet/tree/main/packaging/terraform/terraform-provider-latchet)
with the `aws-router` module.

Set `LATCHET_API_TOKEN` to an organization bearer token with `read`,
`networks:manage`, `keys:create`, and `policy:write` scopes, then apply the
configuration below:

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
  # Reads LATCHET_API_TOKEN and optional LATCHET_API_BASE_URL from the environment.
  org_id = "org-0123456789abcdef"
}

resource "latchet_network" "prod" {
  name = "prod"
}

resource "latchet_join_key" "vpc_router" {
  network_id    = latchet_network.prod.id
  label         = "aws-vpc-router"
  reusable      = true
  tags          = ["router", "aws"]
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

`latchet_join_key.vpc_router.key` is marked sensitive and is returned by the API
only on creation, so keep your Terraform state encrypted. Running
`terraform destroy` removes the AWS router, secret, policy, join key, and
network together.

## Self-hosted

Create the join key on your own server with
`latchet-server --data /var/lib/latchet admin key create --reusable`, and add the
route to your policy file before you apply it. See
[Operate a Latchet server](server.md).
