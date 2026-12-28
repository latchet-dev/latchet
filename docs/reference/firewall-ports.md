# Firewall ports and NAT traversal

Latchet nodes initiate outbound connections only and require no inbound firewall rules. Self-hosted control servers and relays require inbound rules on their listening ports.

Latchet does not tunnel control or relay traffic over TCP 443. Instead, each component uses dedicated ports and reports clear errors when a firewall blocks them.

## Port matrix

### Hosted service (`app.latchet.dev`)

| Direction | Protocol and port | Destination | Purpose | Required |
|---|---|---|---|---|
| Outbound | TCP 443 (HTTPS) | `app.latchet.dev` | Browser sign-in (`latchet login`), short join key discovery, and web panel | Required for sign-in and panel |
| Outbound | TCP 443 (HTTPS) | `get.latchet.dev` | Installer script, CLI updates, and release downloads | Required for install and updates |
| Outbound | TCP 443 (HTTPS) | `status.latchet.dev` | Hosted service status page | Optional |
| Outbound | TCP (control port from join key; default 7300) | Control endpoint in join key | Control channel (mTLS 1.3, ALPN `latchet-ctl/1`) | Required |
| Outbound | UDP (relay ports from network map; default 7301) | Managed relays from network map | Primary relay path when direct UDP fails | Required for relay over UDP |
| Outbound | TCP (relay ports from network map; default 7301) | Managed relays from network map | Relay TLS 1.3 fallback (ALPN `latchet-relay/1`) when UDP is blocked | Required if UDP is blocked |
| Outbound | UDP ephemeral ports | Peer addresses from network map | Direct peer-to-peer QUIC sessions and path probing (`PING`/`PONG`/`CALLME`) | Recommended for direct paths |

For hosted networks, the join key carries the exact control server host and port in its `u` field, while managed relay addresses and ports are delivered dynamically in the network map.

### Self-hosted deployments

| Component | Direction | Protocol and port | Purpose | Required |
|---|---|---|---|---|
| Nodes | Outbound | TCP 7300 (or custom `--advertise` port) | Control channel to `latchet-server` (mTLS 1.3, ALPN `latchet-ctl/1`) | Required |
| Nodes | Outbound | UDP 7301 (or custom `--relay-advertise` port) | Primary relay traffic to embedded or standalone relays | Required for relay over UDP |
| Nodes | Outbound | TCP 7301 (or custom `--relay-advertise` port) | Relay TLS 1.3 fallback (ALPN `latchet-relay/1`) when UDP is blocked | Required if UDP is blocked |
| Nodes | Outbound | UDP ephemeral ports | Direct peer-to-peer QUIC sessions and path probing | Recommended for direct paths |
| `latchet-server` | Inbound | TCP 7300 | Control channel listener (`--listen`, default `:7300`) | Required |
| `latchet-server` (built-in relay) | Inbound | UDP 7301 and TCP 7301 | Embedded relay listener (`--relay`, default `:7301`) | Required unless using standalone relays only |
| `latchet-relay` (standalone) | Inbound | UDP 7301 and TCP 7301 | Standalone relay listener (`--listen`, default `:7301`) | Required on each standalone relay host |

## Outbound-only node behavior

A Latchet node (CLI daemon or SDK process) never requires inbound firewall rules or port forwarding on its host or router:

- Stateful firewalls allow return packets for outbound TCP control connections, outbound relay flows, and outbound UDP hole-punching probes.
- Services published with `latchet expose` or an SDK `serve` call are reachable only over encrypted peer sessions inside the network, never through host inbound ports.
- Eligible daemon nodes that act as peer relays reuse their existing data-plane UDP socket and open no extra listening port (see [Peer relay](../spec/peer-relay.md)).

## Self-hosted inbound rules

On a self-hosted deployment, open inbound ports only on the control server and relay hosts:

- **Control server (`latchet-server`)**: Allow inbound TCP 7300 from nodes. If you use the built-in relay, also allow inbound UDP 7301 and TCP 7301 (see [Operate a Latchet server](../operator/server.md)).
- **Standalone relay (`latchet-relay`)**: Allow inbound UDP 7301 and TCP 7301 from nodes (see [Operate a Latchet relay](../operator/relay.md)).
- **Cloud NAT**: When a VM sits behind 1:1 cloud NAT, bind `--listen` and `--relay` to the private interface address and set `--advertise` and `--relay-advertise` to the public address or DNS name. Binding to `0.0.0.0` on multi-homed hosts can cause UDP replies to leave from the wrong source address, forcing nodes onto TCP fallback.

## NAT traversal and relay fallback

Latchet prefers direct peer-to-peer QUIC connections over ephemeral UDP ports:

1. Nodes discover their observed public UDP addresses through relays and exchange candidate endpoints via the network map and `CALLME` messages.
2. Peers probe each other with signed UDP `PING`/`PONG` messages to punch through stateful firewalls and cone NATs.
3. If a firewall blocks outbound UDP or a peer sits behind symmetric NAT or double NAT, traffic falls back automatically to a relay over UDP (port 7301 by default).
4. If outbound UDP to the relay is also blocked, the node falls back to the relay's TLS 1.3 TCP listener (port 7301 by default).

Relayed connections stay end-to-end encrypted between peers. Relays forward opaque ciphertext only and cannot read application payloads.

Allowing outbound UDP to ephemeral ports and avoiding double NAT lets Latchet upgrade relayed peers to `direct` paths.

## TLS interception and outbound proxies

Latchet pins cryptographic keys instead of using WebPKI certificates:

- The control channel uses mutual TLS 1.3 (`latchet-ctl/1`) and pins the server's Ed25519 public key from the join key.
- Relay TCP fallback uses TLS 1.3 (`latchet-relay/1`) and verifies the relay's self-signed Ed25519 certificate against `relays[].key` in the network map.
- TLS 1.2 and 0-RTT are rejected on both channels.

Because certificates are pinned to Ed25519 keys, any corporate firewall or proxy that decrypts and re-signs TLS traffic breaks control and relay connections with `tls_invalid`.

To work behind an outbound proxy or TLS-inspecting firewall:

- Exclude the control endpoint and relay endpoints from TLS inspection.
- Add the control endpoint (and relay hosts if needed) to `NO_PROXY`, or route through a proxy that tunnels TCP with `CONNECT` without terminating TLS (`LATCHET_PROXY`, `HTTPS_PROXY`, or `ALL_PROXY`).

## Verify connectivity with `latchet doctor`

Run `latchet doctor` (with `sudo` for a system daemon install) or `latchet doctor --json` on a node to test firewall and NAT reachability:

```sh
latchet doctor
latchet doctor --json
```

The checks relevant to firewalls and NAT are:

- **`control`**: Confirms outbound TCP and pinned mTLS 1.3 to the control server. Fails with `control_unavailable` or `timeout` when outbound TCP is blocked, or `tls_invalid` when a proxy intercepts TLS.
- **`proxy`**: Appears when `LATCHET_PROXY`, `HTTPS_PROXY`, or `ALL_PROXY` is set and reports whether the proxy tunnels TCP or terminates TLS.
- **`relay`**: Probes every relay in the network map over both UDP and TCP/TLS fallback. Fails with `relay_unavailable` when no relay answers.
- **`path`**: Reports whether each peer uses a `direct` path or a relay (`relay:...` or `relay-tcp:...`). When a peer stays on a managed relay past initial probing, inspect `fallback_reasons` in `latchet doctor --json` for `udp_blocked`, `hole_punch_timeout`, `direct_blackhole`, or `direct_send_error`.

To test end-to-end connectivity to a specific peer service, run:

```sh
latchet doctor --connect <peer>:<port>
```

For full error code explanations and remediation steps, see [Troubleshooting](../troubleshooting.md).

## Protocol references

- [Control channel](../spec/control.md): mTLS 1.3 transport, Ed25519 pinning, and ALPN `latchet-ctl/1`.
- [Relay](../spec/relay.md): UDP relay protocol and TLS 1.3 TCP fallback (`latchet-relay/1`).
- [Path layer](../spec/path.md): UDP demultiplexing, `PING`/`PONG`/`CALLME`, and relay encapsulation.
