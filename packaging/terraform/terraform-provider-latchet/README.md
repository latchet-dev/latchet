# Terraform Provider for Latchet Cloud

Official Terraform and OpenTofu provider for managing [Latchet Cloud](https://app.latchet.dev) networks, policies, join keys, DNS suffixes and custom names, nodes, ingresses, custom ingress domains, audit webhooks, and CI OIDC trust rules declaratively.

## Requirements

- Terraform 1.5+ or OpenTofu 1.6+
- Go 1.24+ (to build from source)
- A Latchet Cloud API token with the scopes required for the resources you manage

## Installation

```hcl
terraform {
  required_providers {
    latchet = {
      source  = "latchet-dev/latchet"
      version = "~> 0.1"
    }
  }
}

provider "latchet" {
  # Or set LATCHET_API_TOKEN, LATCHET_ORG, and LATCHET_BASE_URL.
  org = "acme"
}
```

## Authentication and Scopes

Configure the provider via attributes or environment variables:

| Attribute | Environment Variable | Default | Description |
|---|---|---|---|
| `api_token` | `LATCHET_API_TOKEN` | (required) | Latchet Cloud API bearer token (sensitive). |
| `org` | `LATCHET_ORG` | (required) | Organization slug or UUID. |
| `base_url` | `LATCHET_BASE_URL` | `https://app.latchet.dev` | Latchet Cloud API base URL. |

Required token scopes by resource:

- `latchet_network`: `read`, `networks:create`, `networks:write`, `networks:delete` (and `policy:write` if setting an initial policy)
- `latchet_policy`: `read`, `policy:write`
- `latchet_join_key`: `read`, `keys:create`, `keys:revoke`
- `latchet_dns_suffix`, `latchet_dns_name`: `read`, `names:write`
- `latchet_node`: `read`, `nodes:write`, `nodes:remove`
- `latchet_ingress`, `latchet_ingress_domain`: `read`, `ingress:manage`
- `latchet_audit_webhook`: `audit_webhooks:manage` (sensitive owner scope)
- `latchet_oidc_trust_rule`: `oidc_trust:manage` (sensitive owner scope)

Human-only boundaries (such as approving or denying public ingress endpoints, approving policy proposals, and managing organization members) remain browser-only in the Latchet Cloud console.

## State Encryption Best Practices

One-time secrets returned on resource creation—specifically `latchet_join_key.key` and `latchet_audit_webhook.signing_secret`—are marked `sensitive = true` in the provider schema so Terraform redacts them from plan diffs and CLI output, and the provider never logs them. However, Terraform stores resource attributes in its state file.

Always protect your state backend:

- Use a remote backend with server-side encryption at rest (for example, S3 with KMS encryption and TLS, GCS with CMEK, or Terraform Cloud / OpenTofu state encryption).
- Restrict read access to state files using least-privilege IAM policies.
- Enable OpenTofu client-side state encryption (`encryption` block) where supported.
- Never commit `terraform.tfstate` to version control.

## Resources and Data Sources

### Resources

- `latchet_network`
- `latchet_policy`
- `latchet_join_key`
- `latchet_dns_suffix`
- `latchet_dns_name`
- `latchet_node`
- `latchet_ingress`
- `latchet_ingress_domain`
- `latchet_audit_webhook`
- `latchet_oidc_trust_rule`

### Data Sources

- `data.latchet_network`
- `data.latchet_policy`
- `data.latchet_nodes`
- `data.latchet_ingress_domain_dns_setup`

## Importing Existing Resources

All stateful resources support `terraform import`:

```sh
terraform import latchet_network.prod <network_id_or_name>
terraform import latchet_policy.prod <network_id_or_name>
terraform import latchet_join_key.router <network>/<join_key_id>
terraform import latchet_dns_suffix.prod <network_id_or_name>
terraform import latchet_dns_name.api <network>/<name_id>
terraform import latchet_node.router <network>/<node_id>
terraform import latchet_ingress.app <network>/<ingress_id>
terraform import latchet_ingress_domain.app <network>/<ingress_id>/<domain_id>
terraform import latchet_audit_webhook.siem <webhook_id>
terraform import latchet_oidc_trust_rule.ci <network>/<rule_id>
```

## Development

```sh
go test -v -race ./...
go build ./...
```
