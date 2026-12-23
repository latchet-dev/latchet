<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Recipe: pass Latchet identity to an HTTP proxy

Pass the calling node's name and tags to an HTTP service, so the backend knows
who connected. The node adds a PROXY protocol header, and the proxy in front of
the service turns it into request headers. This recipe uses HAProxy 3.0.

## Publish the service with the PROXY header

Sign in with `latchet --state-dir /tmp/latchet-service login --name service`.
Alternatively, set `LATCHET_JOIN` to a join key from **Join keys** in the panel
and run `latchet --state-dir /tmp/latchet-service up --name service`.

In another terminal, check the status. Publish the TCP port once `ready` is true.

```sh
latchet --state-dir /tmp/latchet-service status --json
latchet --state-dir /tmp/latchet-service expose add 18081 --target 127.0.0.1:18081 --proxy-protocol --json
```

The node writes one PROXY protocol version 2 header at the start of every
connection. The source address is the calling node's `ip6` and the destination
is this node's `ip6`. The header also carries:

| TLV | Meaning |
|---|---|
| `0xE0` | the peer's node name, UTF-8, 1..=63 bytes |
| `0xE1` | one peer tag, UTF-8, one TLV per tag, at most 16 |
| `0xE2` | `0x01` when the peer is a node of another network that this node is shared with, otherwise absent |

See the [local services specification](../spec/local-services.md) for
the wire format.

## Put HAProxy in front of the backend

The proxy listens with `accept-proxy` so it expects the header. It must delete
any identity headers the client sent, or a caller could claim any identity. Then
it sets them from the TLVs:

```haproxy
global
    log stdout format raw local0

defaults
    mode http
    timeout connect 5s
    timeout client 30s
    timeout server 30s

frontend latchet
    bind 127.0.0.1:18081 accept-proxy
    http-request del-header X-Latchet-Node
    http-request del-header X-Latchet-Tags
    http-request set-header X-Latchet-Node %[fc_pp_tlv(0xE0)]
    http-request set-header X-Latchet-Tags %[fc_pp_tlv(0xE1)]
    default_backend app

backend app
    server app 127.0.0.1:18080
```

Run HAProxy in the same network namespace as the daemon (the host itself, or a
container sidecar), so that `127.0.0.1:18081` is the published port. On the host:

```sh
haproxy -f /etc/latchet/haproxy.cfg
```

As a sidecar of the container that runs the daemon, set `SERVICE_CONTAINER` to
that container's name:

```sh
docker run -d --name latchet-haproxy \
    --network container:"$SERVICE_CONTAINER" \
    -v /etc/latchet/haproxy.cfg:/usr/local/etc/haproxy/haproxy.cfg:ro \
    haproxy:3.0
```

## Verify

Set `LATCHET_JOIN` to a separate join key for the client.

```sh
latchet --state-dir /tmp/latchet-client up --name client &
latchet --state-dir /tmp/latchet-client status --json
```

Once the client is ready, ask the administrator to allow `client` to reach
`service` on `tcp:18081`. After approval, start the forward and send headers
that the proxy must replace.

```sh
latchet --state-dir /tmp/latchet-client forward add 18443 service:18081
curl -sS -H 'X-Latchet-Node: forged' -H 'X-Latchet-Tags: forged' http://127.0.0.1:18443/
```

The backend receives `X-Latchet-Node: client` with any forged client header
stripped.

## Limits

* TCP only: `--proxy-protocol` cannot be combined with `--udp`.
* One header per connection, before any application bytes.
* The proxy must bind with `accept-proxy`; a plain listener rejects the
  connection because the first bytes are not HTTP.
* Node name and tags are metadata, not authorization: the node still applies
  the policy and the published-port check before forwarding.
