# Operating the control server

For self-hosted deployments. The hosted service at <https://app.latchet.dev>
needs none of this.

## Run a server

The control server is `latchet-server`. The relay carries traffic when two nodes
cannot reach each other directly. It is built into the server, or runs on its
own as `latchet-relay`.

Use the container images `ghcr.io/latchet-dev/latchet-server` and
`ghcr.io/latchet-dev/latchet-relay` (tagged with the release). Or build them
from the [`latchet-dev/latchet`](https://github.com/latchet-dev/latchet)
repository (`crates/latchet-server` and `crates/latchet-relay`):

```sh
cargo build --release -p latchet-server -p latchet-relay
```

Create the network once, on a host that nodes can reach, then run the server:

```sh
latchet-server --data /var/lib/latchet init --advertise net.example.com
latchet-server --data /var/lib/latchet run
```

`init` prints the server key and a first join key (`--json` prints them as
JSON). `--advertise` is the name or address written into join keys; repeat it
for a standby (see [Running a standby control plane](../reference/cold-standby.md)).

Open TCP 7300 for nodes to reach the server, and UDP and TCP 7301 for the
built-in relay. Run `latchet-server run` under systemd or another supervisor.

Make a join key for each node or group of nodes and install the nodes with it
([Install a Latchet node](install.md)):

```sh
latchet-server --data /var/lib/latchet admin key create --tags web
```

The administration commands use a local socket in the data directory, so they
run on the server host, as the user that owns the directory.

With Docker Compose, `packaging/docker/compose.yml` runs the server and a
standalone relay (on the host network). Create the network without the
built-in relay, start both, then register the relay with the `relay-key` line it
prints:

```sh
docker compose -f packaging/docker/compose.yml run --rm server \
    --data /data init --no-relay --advertise net.example.com
docker compose -f packaging/docker/compose.yml up -d server
LATCHET_SERVER_KEY='<server-key>' \
    docker compose -f packaging/docker/compose.yml up -d relay
docker compose -f packaging/docker/compose.yml exec server latchet-server \
    --data /data admin relay add main '<relay-key>' \
    --udp net.example.com:7301 --tcp net.example.com:7301
```

[Operating a relay](relay.md) covers relays behind NAT, standalone relays and
moving a relay.

## Open-file limit

The default open-file limit of 1024 caps a network at roughly 900 concurrent
nodes; additional connections fail to accept and nodes keep retrying. Raise
`NOFILE` (for example `LimitNOFILE=65535` in systemd or `ulimit -n 65535`)
before running a larger network.

## Download and documentation addresses

When a node's release does not match the server's, the error tells the node
where to install the release from and where the steps are. By default those are
the public download and documentation sites. A server whose release is not on
the public site, for example one you build yourself, names its own:

```sh
latchet-server run --download-url https://get.example.com --docs-url https://docs.example.com
```

The same values can come from `LATCHET_DOWNLOAD_URL` and `LATCHET_DOCS_URL`.
Each has to be an `http` or `https` address.

## Data directory

The server owns a data directory (mode `0700`) with these files:

| File | Content | Permissions |
|---|---|---|
| `server.key` | 64 lowercase hex characters of the server Ed25519 seed and one `\n` | `0600` |
| `server.key.next` | Announced next server key and switch time, present while a rotation is scheduled | `0600` |
| `server.json` | Server state JSON | `0600` |
| `policy.json` | Active policy document JSON | `0600` |
| `audit.key` | PKCS#8 Ed25519 key that signs approval log checkpoints | `0600` |
| `audit-leaves.bin` | Approval log entries, appended in order | `0600` |
| `audit-checkpoint.txt` | Latest signed checkpoint of the approval log | `0600` |
| `server.lock` | Exclusive lock held by the running server | `0600` |
| `admin.sock` | Local administration Unix socket | `0600` |

The server refuses to start if `policy.json` does not match its recorded digest
in `server.json`. Change policy only through the proposal and approval commands
(see [Policy guide](../reference/policy-guide.md)).

## Backup and restore

Create a consistent snapshot over the local administration socket:

```sh
latchet-server --data /var/lib/latchet admin backup --out backup.json
```

The bundle (mode `0600`) contains `server.json`, `policy.json`, `server.key`,
the approval log (`audit.key`, `audit-leaves.bin`, `audit-checkpoint.txt`), and
`server.key.next` when present. Protect it like `server.key`: anyone who can
read it can operate as the control server for the network.

Restore a data directory with the server stopped:

```sh
latchet-server restore --from backup.json --data /var/lib/latchet
```

Pass `--force` to overwrite a non-empty directory. For cold-standby failover,
see [Running a standby control plane](../reference/cold-standby.md).

## Exporting connection events

Nodes report observed connection attempts (kept in aggregated form for up to
7 days). Export those summaries over the local administration socket:

```sh
latchet-server --data /var/lib/latchet admin events export --out events.jsonl [--since <unix-seconds>]
```

Each line is one JSON object written with mode `0600`:

| Field | Type | Meaning |
|---|---|---|
| `source` | string | Reporting node ID (64 lowercase hex characters) |
| `destination` | string | Destination node ID (64 lowercase hex characters) |
| `proto` | string | `tcp` or `udp` |
| `port` | integer | Destination port |
| `result` | string | `allowed`, `denied`, or `not_published` |
| `count` | integer | Attempts with this shape |
| `last_ts` | integer | UNIX seconds of the most recent attempt |

Only summaries with `last_ts >= since` are written (`since` defaults to `0`).
Events are self-reported by nodes for observation and policy drafting, not
authoritative audit records.

## Reviewing access requests

Nodes can ask for access to a port with `latchet request <target>:<port> --reason "..."`.
A request never changes the active policy. Review pending requests over the
local administration socket:

```sh
latchet-server --data /var/lib/latchet admin requests list [--status pending] [--json]
latchet-server --data /var/lib/latchet admin requests approve <request-id> [--note "..."] [--json]
latchet-server --data /var/lib/latchet admin requests deny <request-id> [--note "..."] [--json]
```

`approve` creates a pending policy proposal without applying it; review and
apply the proposal with `admin policy diff <proposal-id>` and
`admin policy apply <proposal-id> --yes-i-reviewed <proposal-id>`. `deny`
notifies the requesting node with any optional `--note`. Every created request,
approval, and denial is appended to `access-requests-audit.jsonl` in the data
directory.
