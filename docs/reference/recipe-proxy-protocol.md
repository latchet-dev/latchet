<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Recipe: pass Latchet identity to an HTTP proxy

A Latchet node that publishes an HTTP service can pass the calling node's
identity to the proxy in front of the service. The node writes a PROXY
protocol version 2 header, the proxy reads the two Latchet TLVs and turns them
into request headers, and the backend sees who really connected. The proxy
must delete any headers of the same name that the client sent, or a caller
could claim any identity it likes.

This recipe uses HAProxy 3.0.

## Publish the service with the PROXY header

Sign in with `latchet login` or run the daemon with a join key from **Join keys**
in the panel (`https://app.latchet.dev`) in `LATCHET_JOIN`. Once `status --json`
shows `"ready":true`, publish the proxy port with `--proxy-protocol` (TCP only):

```sh
latchet --state-dir /tmp/latchet-service up --name service &
latchet --state-dir /tmp/latchet-service status --json
latchet --state-dir /tmp/latchet-service expose add 18081 --target 127.0.0.1:18081 --proxy-protocol --json
```

The node opens the published port in the network and writes one PROXY
protocol version 2 header on every accepted connection before the application
bytes. The address part is TCP over IPv6: the source is the calling node's `ip6`
and the destination is this node's `ip6`. The header also carries:

| TLV | Meaning |
|---|---|
| `0xE0` | the peer's node name, UTF-8, 1..=63 bytes |
| `0xE1` | one peer tag, UTF-8, one TLV per tag, at most 16 |

See the [local services specification](../spec/local-services.md) for
the wire format.

## Put HAProxy in front of the backend

The proxy listens with `accept-proxy` so it expects the header, removes any
client-supplied identity headers, then sets them from the TLVs:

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

Approve a policy rule under **Access** in the panel allowing `client` to reach
`service` on `tcp:18081`. Start a second node with its own join key, wait for it
to register before starting the forward, then send an identity header that the
proxy must replace:

```sh
latchet --state-dir /tmp/latchet-client up --name client &
latchet --state-dir /tmp/latchet-client status --json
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
