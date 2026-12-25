# Operating a relay

Standalone `latchet-relay` servers work with both self-hosted control servers
and organizations on hosted Latchet Cloud (<https://app.latchet.dev>). Networks
on hosted Latchet Cloud use managed relays automatically, and organization
admins can also attach their own regional relays while keeping managed relays
as automatic fallback.

## Attaching a relay to hosted Latchet Cloud

An organization admin or owner on <https://app.latchet.dev> can attach a
standalone `latchet-relay` without modifying the relay binary:

1. Fetch the active region public key from **Settings → Relays** in the
   Console, or query the public read-only endpoint:

   ```sh
   curl -fsSL https://app.latchet.dev/api/v1/region-key
   ```

2. Open inbound UDP and TCP port `7301` on the relay host's public IP address,
   then start `latchet-relay` with that region key and your public `ip:port`:

   ```sh
   latchet-relay run \
     --server-key '<region-public-key>' \
     --advertise '<public-ip>:7301'
   ```

   Copy the 64-character lowercase hex value from the `relay-key` line printed
   at startup.

3. Register the relay in **Settings → Relays** (or via
   `POST /api/v1/orgs/{org}/relays`) with a name, the globally routable IPv4 or
   IPv6 `ip:port` literal (hostnames and private/loopback addresses are
   rejected), and the 64-character lowercase hex `public_key`.

The control plane probes the relay's public TCP address immediately and on its
regular health schedule. Healthy organization relays are distributed to every
network in that organization ahead of managed relays; if all organization
relays fail health checks, nodes automatically fall back to healthy managed
relays. Relays only forward WireGuard-encrypted payloads authenticated by
region-signed tickets and never see plaintext traffic.

## Running a relay behind cloud NAT

When a cloud provider maps a public IPv4 address to a private address on the VM,
bind to the private address and advertise the public address or a hostname with
an IPv4 DNS record pointing to it. Allow inbound TCP 7300 for the control
server and UDP and TCP 7301 for the relay in the cloud firewall.

For an embedded relay:

```sh
latchet-server --data /var/lib/latchet init \
  --listen 10.0.0.10:7300 --advertise relay.example.net \
  --relay 10.0.0.10:7301 --relay-advertise relay.example.net:7301
latchet-server --data /var/lib/latchet run
```

For an existing embedded relay, set `--relay-advertise` to the public relay
address in the server's service definition and restart the server.

For a standalone relay, start it with the control server's public key (flags
`--server-key` and `--advertise` can also be set via `LATCHET_SERVER_KEY` and
`LATCHET_RELAY_ADVERTISE`):

```sh
latchet-relay run --server-key '<server-public-key>' \
  --listen 10.0.0.10:7301 --advertise relay.example.net:7301
```

On a host with several addresses, `--listen` must name the one that nodes
connect to. With `0.0.0.0` the system may answer from another address; nodes
drop those replies and fall back to the slower TCP path. The Compose file reads
this address from `LATCHET_RELAY_LISTEN`.

In Docker, run `latchet-relay` with `network_mode: host` (not bridge port
mapping) and mount a persistent named volume at `/data` for `relay.key`. The
official image runs as user `latchet` (uid `10001`) with `/data` pre-owned by
`10001:10001`; if you bind-mount a host directory instead of a named volume,
`chown 10001:10001` that directory first.

Register the key and addresses from the `relay-key`, `relay-udp`, and
`relay-tcp` startup lines on the control server:

```sh
latchet-server --data /var/lib/latchet admin relay add cloud '<relay-public-key>' \
  --udp relay.example.net:7301 --tcp relay.example.net:7301
```

## Replacing or moving a relay

Do not copy `relay.key` from an old machine to a new one. Keep each relay host
bound to a key generated locally and rotate through the control server:

1. Start the new relay on the destination host so it creates a fresh key and
   prints its `relay-key` and advertised endpoints.
2. Register the new relay on the control server under a distinct ID:

   ```sh
   latchet-server --data /var/lib/latchet admin relay add cloud-2 '<new-relay-key>' \
     --udp relay2.example.net:7301 --tcp relay2.example.net:7301
   ```

3. Wait for connected nodes to learn about the new relay and move their
   traffic onto it.
4. Decommission the old relay and remove its entry from the control server:

   ```sh
   latchet-server --data /var/lib/latchet admin relay remove cloud
   ```

Use `--replace` when updating addresses on an existing relay host whose key did
not change.

## Trusted server keys and pools

* Pass up to four `--server-key <64-hex>` flags on a standalone relay (for
  example during control-server key rotation).
* An embedded relay follows the control server's key rotation automatically.
* Pass `--pool <pool>` (1 to 32 characters from `a-z`, `0-9`, `-`) to restrict a
  standalone relay to tickets issued for that pool.

## Peer relays (daemon-hosted)

Online `latchet` daemons automatically help relay end-to-end encrypted traffic
between peers in the same network when direct UDP fails or a peer-relay path
has lower latency and loss than a platform relay. Peer relays reuse the daemon's
existing UDP socket and grant no application access. The daemon gives its own
traffic priority. Up to 64 sessions share spare bandwidth without a fixed cap.
The daemon drops relayed packets under congestion. Embedded SDK nodes are client-only and never host peer relays.

To stop hosting peer relays, choose the option that matches your daemon:

* On a running daemon, run `latchet set relay off`. It takes effect immediately.
* To start a foreground daemon with hosting off, run `latchet up --relay=off`.
* If the start command, environment or config file sets `relay`, turn it off
  there and restart the daemon.

Or exclude a node or disable peer relays for the network on a self-hosted
control server:

```sh
latchet-server --data /var/lib/latchet admin node peer-relay <node> off
latchet-server --data /var/lib/latchet admin relay peer-relay off
```

See [Peer relay specification](../spec/peer-relay.md) for the full protocol,
selection rules, and security model.

## Local statistics socket

Pass `--stats-socket PATH` to expose a local read-only Unix domain socket
(mode `0600`). Connecting to the socket returns one compact JSON line containing
aggregate counters per `network` (22-char network ID), neighbor `links`
(`rtt_p50_us`, `rtt_p95_us`, `jitter_us`, probe and byte counts), `demand`, and
optional `multihop` counters — never node IDs, addresses, tickets, or payload
bytes:

```json
{
  "version": 1,
  "relay": "0404040404040404040404040404040404040404040404040404040404040404",
  "timestamp_unix": 1760000000,
  "networks": [
    {
      "network": "EREREREREREREREREREREQ",
      "rx_bytes": 2400,
      "tx_bytes": 2400,
      "rx_packets": 2,
      "tx_packets": 2
    }
  ],
  "links": [
    {
      "peer": "0505050505050505050505050505050505050505050505050505050505050505",
      "rtt_p50_us": 12000,
      "rtt_p95_us": 15000,
      "jitter_us": 500,
      "probes_sent": 60,
      "probes_lost": 1,
      "bytes": 65536,
      "packets": 64
    }
  ],
  "demand": [
    {
      "peer": "0505050505050505050505050505050505050505050505050505050505050505",
      "service_class": "interactive",
      "bytes": 4096
    }
  ]
}
```
