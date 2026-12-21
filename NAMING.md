# Names

Use the Rust constants in `crates/latchet-proto/src/naming.rs` for runtime
values. Package manifests and command examples use the names below.

Download prebuilt installers and SDK packages from `DOWNLOAD_URL` or build
from source. Published Rust crates (`latchet-proto`, `latchet-sys`,
`latchet-audit`, `latchet-policy`, `latchet-tun`, `latchet-core`, `latchet`,
`latchet-control`, and `latchet-ffi` on crates.io) and `latchet` packages on
PyPI and npm ship alongside `v0.2.3`.

| Constant | Value | Used for |
|---|---|---|
| `PRODUCT_NAME` | Latchet | Product name |
| `BINARY_NAME` | latchet | Command line binary and daemon |
| `RUST_SDK_CRATE` | latchet | Rust SDK crate name |
| `PYTHON_PACKAGE` | latchet | Python distribution and import name |
| `NODE_PACKAGE` | latchet | npm package name |
| `GITHUB_ORG` | latchet-dev | GitHub organization hosting the public repositories |
| `REPO_LATCHET` | https://github.com/latchet-dev/latchet | Where Latchet is developed: SDKs, CLI, protocol, control server and relay, lab, docs, agent kit |
| `REPO_SERVER` | https://github.com/latchet-dev/latchet-server | Archived; the control server, relay and lab are developed in `REPO_LATCHET` |
| `REPO_GO` | https://github.com/latchet-dev/latchet-go | Go SDK module, a mirror generated from `REPO_LATCHET` |
| `REPO_DOCS` | https://github.com/latchet-dev/latchet-docs | Documentation, a mirror generated from `REPO_LATCHET` |
| `REPO_SKILLS` | https://github.com/latchet-dev/latchet-skills | Agent kit, a mirror generated from `REPO_LATCHET` |
| `CONTAINER_IMAGE` | ghcr.io/latchet-dev/latchet | Official container image |
| `OPERATOR_IMAGE` | ghcr.io/latchet-dev/latchet-operator | Kubernetes operator container image |
| `SERVER_IMAGE` | ghcr.io/latchet-dev/latchet-server | Control server container image |
| `RELAY_IMAGE` | ghcr.io/latchet-dev/latchet-relay | Standalone relay container image |
| `HELM_CHART_OCI` | oci://ghcr.io/latchet-dev/charts/latchet | Official Helm chart OCI reference |
| `OPERATOR_HELM_CHART_OCI` | oci://ghcr.io/latchet-dev/charts/latchet-operator | Official Kubernetes operator Helm chart OCI reference |
| `DOMAIN_SUFFIX` | latchet.internal | Suffix of node names inside a network |
| `DOWNLOAD_URL` | https://get.latchet.dev | Release download and installer site base URL |
| `LOGIN_URL` | https://app.latchet.dev | Sign-in site of the hosted service; `latchet login` uses it unless `--server` or `LOGIN_SERVER_ENV` says otherwise |
| `LOGIN_SERVER_ENV` | LATCHET_LOGIN_SERVER | Environment variable that points `latchet login` at another sign-in site |
| `SKILL_ARCHIVE` | latchet-skill.tar.gz | Agent skill archive served beside the installers; it unpacks to a `latchet/` directory |
| `DOCS_URL` | https://docs.latchet.dev | Documentation site base URL |
| `JOIN_TOKEN_PREFIX` | latchet1. | Prefix of a join key |
| `SHORT_JOIN_KEY_PREFIX` | latchet1_ | Prefix of a short join key |
| `JOIN_DISCOVERY_PATH` | /.well-known/latchet-join | Path of the discovery document a short join key points at |
| `JOIN_TOKEN_ENV` | LATCHET_JOIN | Environment variable that carries a join key |
| `ALPN` | latchet/1 | QUIC application protocol name |
| `CONTROL_ALPN` | latchet-ctl/1 | ALPN of the version 2 control channel |
| `RELAY_ALPN` | latchet-relay/1 | ALPN of the version 2 TCP relay fallback |
| `PROTOCOL_VERSION` | 2 | Wire protocol version |
| `DEFAULT_CONTROL_PORT` | 7300 | Control plane TCP port |
| `DEFAULT_RELAY_PORT` | 7301 | Relay UDP and TCP port |
| `RELAY_ROUTE_IPV4_CIDR` | 100.127.0.0/24 | The hop address of each relay in TUN traceroute replies, in the default local block |
| `MAPPED_IPV4_CIDR` | 100.127.128.0/17 | Local-only addresses of TUN mode (names the resolver maps onto routes, connection identities, the resolver). In the default local block. Proxy tools use 198.18.0.0/15 for fake addresses, so TUN mode takes 198.19.0.0/16 or 198.18.0.0/16 only when nothing on the host uses it |
| `LOCAL_BLOCK_CANDIDATES` | 100.127.0.0/16, 198.19.0.0/16, 198.18.0.0/16, 10.213.0.0/16 | Blocks TUN mode can take its local-only IPv4 addresses from, in order; a node takes the first one nothing on the host uses and keeps it |
| `FAKE_IP_PROBE_NAME` | example.com | Public name TUN mode looks up through the system resolver; an answer in 198.18.0.0/15 means the DNS server hands out fake-ip addresses, and the blocks there are not used |
| `LOCAL_BLOCK_SELF_HOST` | .1.1 | Host part of the TUN adapter address inside the chosen block |
| `LOCAL_RESERVED_IPV6_CIDR` | fd81:a0f3:8d5a::/48 | Unique local IPv6 prefix kept for TUN mode's local-only use |
| `DNS_OVERLAY_ADDR` | 100.127.255.53 | The local resolver of TUN mode, in the default local block |
| `LOCAL_PROXY_PLACEHOLDER_ADDR` | 100.127.255.254 | Reserved: the DNS answer of `--local-proxy` for a private DNS name when TUN mode is off; nothing routes to it |
| `RELAY_AUTH_CONTEXT` | latchet-relay-auth | Signature context for relay authentication |
| `NODE_KEY_FILE` | node.key | Node private key file name |
| `STATE_FILE` | state.json | Node state file name |
| `POLICY_FILE` | policy.json | Server policy file name |
| `ADMIN_SOCKET_FILE` | admin.sock | Server admin socket file name |
| `DAEMON_SOCKET_FILE` | daemon.sock | CLI to daemon socket file name |

The documentation site URL is written as `<DOCS_URL>` in the repository and
replaced by the build script when the site is generated.

## Terms

User-facing text in every language uses the terms below. Keep a term in English
where Chinese and Japanese developers normally write it in English. A new
user-facing concept gets a row here before it appears in docs, the CLI or the
panel. `scripts/lint-public.py` and the hosted panel's copy check fail on any
word in the last column.

| Concept | English | 中文 | 日本語 | Do not write |
|---|---|---|---|---|
| Names that resolve only inside a network | private DNS names | 私有域名、私有 DNS | プライベート DNS 名 | `private names`, `a private name`, `私网名字`, `按名字访问`, `プライベートな名前` |
| A node name with the network suffix | full domain name | 完整域名 | 完全なドメイン名 | `全名` |
| A node's address in the network | Latchet IP | Latchet IP | Latchet IP | `overlay address`, `覆盖网地址` |
| What the control plane sends each node about its network | network map | network map | network map | `网络图`, `网络映射` |
| The code shown by `latchet login` and checked on the web page | code | 验证码 | 確認コード | `短码` |
| PAC scripts, rule sets and DNS lists served by the local proxy | files, rule files | 规则文件 | ルールファイル | |
| A paid tier | plan | 套餐 | プラン | `计划与用量` |
| A policy change that lets more traffic through | widens access | 放宽访问 | アクセスを広げる | `暴露面` |
| A worked example in the docs | example | 示例 | 例 | `配方` |
| The servers that terminate public ingress | edge servers | 边缘节点 | エッジサーバー | |
| Ending a key or token's validity | revoke | 撤销 | 取り消す | `吊销` |
| A value stored in a CI platform's settings | secret | secret | secret | |
| AI tools that work in a project or on a machine for you | agent | Agent | Agent | `coding agent`, `编码 agent`, `编程 agent` |
| Kept in English in every language | TUN, DNS, SDK, CLI, skill, prompt, PAC | | | |
