# Latchet router for an AWS VPC

This module starts one or more small EC2 instances in your VPC. Each one is a
Latchet node with the router role on. Other nodes then reach private addresses
in the VPC, as far as your policy allows. The full walkthrough is in
[Connect an AWS VPC](../../../docs/operator/aws-vpc.md).

The routers need no inbound port. Their security group has no inbound rule and
allows outbound TCP and UDP only.

## Example

```hcl
module "latchet_router" {
  source = "github.com/latchet-dev/latchet//packaging/terraform/aws-router"

  vpc_id              = "vpc-0123456789abcdef0"
  subnet_ids          = ["subnet-0123456789abcdef0"]
  join_key_secret_arn = "arn:aws:secretsmanager:eu-west-1:111122223333:secret:latchet-join-AbCdEf"
}

output "router_security_group_id" {
  value = module.latchet_router.security_group_id
}
```

Pin the source to a release with `?ref=<tag>`. The secret must already exist and
hold the join key as plain text.

## Inputs

| Name | Default | What it does |
|---|---|---|
| `vpc_id` | required | The VPC. |
| `subnet_ids` | required | Subnets for the routers, used in turn. Each needs outbound internet access. |
| `join_key_secret_arn` | required | The Secrets Manager secret that holds the join key. |
| `join_key_kms_key_arn` | `""` | The customer-managed KMS key of the secret, if it has one. |
| `name` | `vpc-router` | Node name. With more than one router: `<name>-1`, `<name>-2`. |
| `router_count` | `1` | Number of routers. |
| `instance_type` | `t4g.nano` | Any Arm or x86 type. The AMI follows the type. |
| `assign_public_ip` | `false` | Set to `true` in a public subnet. |
| `root_volume_gb` | `8` | Size of the encrypted root volume. |
| `latchet_version` | latest | Latchet version to install. |
| `tags` | `{}` | Extra tags. |

## Outputs

| Name | What it is |
|---|---|
| `security_group_id` | The routers' security group. Allow it on your services. |
| `node_names` | The Latchet node names, for `node:<name>` in a route. |
| `instance_ids` | The EC2 instance ids. |

## How the join key stays protected

- Terraform only knows the secret's ARN. It never reads the secret, so the key
  is not in the variables, the plan or the state.
- The instance role may read that one secret (and decrypt it with the KMS key,
  if you name one). It has no other permission.
- The instance reads the key at boot over the AWS API. The user data holds the
  ARN, not the key.
- The instance requires IMDSv2 and has an encrypted root volume.

The Latchet installer writes the key to a root-only file in `/etc/latchet` for
the first start. The node keeps its own identity after that and does not need
the key again.

## Notes

- With more than one router, name them all in the route's `via`, the preferred
  one first. New connections move to the next one when a router goes down.
- Each instance joins with the same key, so use a key that can be used more than
  once.
- A newer AMI does not replace running routers. A change to the user data does.

Apache-2.0, like the rest of `packaging/`.
