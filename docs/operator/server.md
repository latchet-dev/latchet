# Operating the control server

For self-hosted deployments. The hosted service at <https://app.latchet.dev>
needs none of this.

## Run a server

The control server is `latchet-server`. The relay carries traffic when two nodes
cannot reach each other directly. It is built into the server, or runs on its
own as `latchet-relay`.

Use the official container images `ghcr.io/latchet-dev/latchet-server` and
`ghcr.io/latchet-dev/latchet-relay` (tagged with the release; amd64, arm64, and
riscv64). The one-line installer at `https://get.latchet.dev` installs only the
`latchet` client, not the server or relay. To run bare binaries on a Linux host
without building from source, extract `/usr/local/bin/latchet-server` (or
`latchet-relay`) from the matching container image, or build them from the
[`latchet-dev/latchet`](https://github.com/latchet-dev/latchet) repository
(`crates/latchet-server` and `crates/latchet-relay`):

```sh
cargo build --release -p latchet-server -p latchet-relay
```

A binary copied out of an image needs glibc 2.31 or newer (2.34 on riscv64). On
an older system or one without glibc, such as Alpine, it fails to start with
`not found`; run the container image there instead.

Create the network once, on a host that nodes can reach, then run the server:

```sh
latchet-server --data /var/lib/latchet init --advertise net.example.com
latchet-server --data /var/lib/latchet run
```

`run` needs an initialized data directory: on an empty one it stops and prints
the `init` command to run first.

With the container image, keep the data directory in a volume, run `init` once,
then start the server:

```sh
docker run --rm -v latchet-server-data:/data \
    ghcr.io/latchet-dev/latchet-server:0.2.8 --data /data init --advertise net.example.com
docker run -d --name latchet-server --restart unless-stopped --network host \
    -v latchet-server-data:/data ghcr.io/latchet-dev/latchet-server:0.2.8
```

The image runs as uid `10001`. To bind-mount a host directory instead of a named
volume, first `chown 10001:10001` it. Run the administration commands inside the
container, for example
`docker exec latchet-server latchet-server --data /data admin key create --tags web`.
The image keeps its data in `/data`, so use `--data /data` wherever this page
shows `--data /var/lib/latchet`.

`init` prints the server key, the first join key ID (`k1`), and the first join
key (`--json` prints them as `server_key`, `join_key_id`, and `join_key`).
`--advertise` is the hostname, IP address, or `host:port` written into join
keys (when the port is omitted, the `--listen` port is used); repeat it for a
standby (see [Running a standby control plane](../reference/cold-standby.md)).
Without it the join key points at `localhost` and works only on the server host.

The first join key can be used by any number of machines and does not expire.
Once your first machines have joined, revoke it with `admin key revoke k1`. In a
network created with `--lock`, the first join key admits one node.

An unpublished port on a node is unreachable, and access rules decide which
nodes can reach a published port. A network created by `latchet-server init`
starts with one allow-all rule (`*` to `*` on all ports) so your first nodes
can reach each other right away. Before putting production services on the
network, replace that starting rule with least-privilege rules using
`admin policy propose` and `admin policy apply` (see
[Policy guide](../reference/policy-guide.md#self-hosted)).

Open TCP 7300 for nodes to reach the server, and UDP and TCP 7301 for the
built-in relay (see [Firewall ports and NAT traversal](../reference/firewall-ports.md)).
Run `latchet-server run` under systemd or another supervisor.

Make a join key for each node or group of nodes and install the nodes with it
([Install a Latchet node](install.md)). A key admits one node unless you pass
`--reusable`, so a key shared by several machines needs it:

```sh
latchet-server --data /var/lib/latchet admin key create --tags web --reusable
```

`--ttl` limits how long the key can be used. A node admitted by the key also
leaves the network this long after it joins.

`admin node remove <node-name>` takes a node out of the network. A machine that
still has a join key that can admit nodes joins again as a new node, so revoke
that key too with `admin key revoke <key-id>`; the remove command prints the id
when this applies.

To change the domain suffix that node names live under (default
`latchet.internal`), run `admin suffix set <suffix>` (for example
`latchet-server --data /var/lib/latchet admin suffix set int.example.com`).
Online nodes receive the new suffix automatically in their next network map
update without restarting.

The administration commands use a local socket in the data directory, so they
run on the server host, as the user that owns the directory.

To exclude an individual daemon from hosting peer relays, or to toggle peer
relays for the entire network:

```sh
latchet-server --data /var/lib/latchet admin node peer-relay <node-name> off
latchet-server --data /var/lib/latchet admin node peer-relay <node-name> on
latchet-server --data /var/lib/latchet admin relay peer-relay off
latchet-server --data /var/lib/latchet admin relay peer-relay on
```

Excluding a node or disabling peer relays takes effect on online daemons within
seconds without restarting them. Administrator `on` never overrides a daemon's
local `latchet set relay off` opt-out.

With Docker Compose, `packaging/docker/compose.yml` runs the server and a
standalone relay (on the host network). From a clone of the repository, create
the network without the built-in relay and start the server:

```sh
docker compose -f packaging/docker/compose.yml run --rm server \
    --data /data init --no-relay --advertise net.example.com
docker compose -f packaging/docker/compose.yml up -d server
```

Put the server key printed by `init` and the reachable relay `HOST:PORT` in
`packaging/docker/.env`, which Compose reads on every later command:

```sh
LATCHET_SERVER_KEY=<server-key>
LATCHET_RELAY_ADVERTISE=net.example.com:7301
```

On a host with several addresses, add `LATCHET_RELAY_LISTEN=<address>:7301` with
the address nodes connect to; see [Relay operations](relay.md).

Start the relay, then register it with the `relay-key` line it prints:

```sh
docker compose -f packaging/docker/compose.yml up -d relay
docker compose -f packaging/docker/compose.yml logs relay
docker compose -f packaging/docker/compose.yml exec server latchet-server \
    --data /data admin relay add main '<relay-key>' \
    --udp net.example.com:7301 --tcp net.example.com:7301
```

[Operating a relay](relay.md) covers relays behind NAT, standalone relays and
moving a relay.

## Try it on one machine

This walkthrough runs its own control server on your machine, joins two nodes
to it, and reaches a service published by one from the other.

Run it in one Bash shell. You need the `latchet` CLI (see
[Install only the command-line tool](install.md#install-only-the-command-line-tool)),
`latchet-server` (see [Run a server](#run-a-server)), Python 3, and `curl`.

### 1. Prepare a temporary workspace

Create a temporary directory and a cleanup handler for the demo processes.

```sh
DEMO="$(mktemp -d)"
pids=()
cleanup() {
    if (( ${#pids[@]} )); then
        kill "${pids[@]}" 2>/dev/null || true
        wait "${pids[@]}" 2>/dev/null || true
    fi
}
trap cleanup EXIT
```

### 2. Create a network

Initialize the network and start the control server. The join key goes in
`LATCHET_JOIN`, not in a file. A newly initialized
network starts with one allow-all rule for published ports; tighten it with `admin policy propose` / `admin policy apply` before production use.

```sh
LATCHET_JOIN="$(latchet-server --json --data "$DEMO/server" init \
    --listen 127.0.0.1:17300 --relay 127.0.0.1:17301 --advertise 127.0.0.1 \
    | python3 -c 'import json, sys; print(json.load(sys.stdin)["join_key"])')"
latchet-server --data "$DEMO/server" run > "$DEMO/server.log" 2>&1 &
pids+=("$!")
```

Server logs go to `$DEMO/server.log`.

### 3. Join two nodes

Start `alice` and `bob`, wait until both are online, and ping `bob` from `alice`.

```sh
LATCHET_JOIN="$LATCHET_JOIN" latchet up --state-dir "$DEMO/alice" --name alice > "$DEMO/alice.log" 2>&1 &
pids+=("$!")
LATCHET_JOIN="$LATCHET_JOIN" latchet up --state-dir "$DEMO/bob" --name bob > "$DEMO/bob.log" 2>&1 &
pids+=("$!")
wait_for() {
    local deadline=$((SECONDS + 30))
    until "$@"; do
        if (( SECONDS >= deadline )); then
            printf 'Timed out. Check the logs in %s.\n' "$DEMO" >&2
            return 1
        fi
        sleep 0.2
    done
}
registered() {
    latchet status --json --state-dir "$1" 2>/dev/null | grep '"registered"' >/dev/null
}
wait_for registered "$DEMO/alice"
wait_for registered "$DEMO/bob"
latchet ping bob --json --state-dir "$DEMO/alice"
```

Sample output from `latchet ping bob --json`:

```json
{"node":"<64-hex>","name":"bob","path":"direct","rtt_ms":1,"elapsed_ms":2}
```

### 4. Publish and reach a service

Serve HTTP on `alice` port 18080 and publish it. On `bob`, forward local port 18081 to it, then fetch it.

```sh
mkdir "$DEMO/www"
printf 'hello from Latchet\n' > "$DEMO/www/index.html"
python3 -m http.server 18080 --bind 127.0.0.1 --directory "$DEMO/www" > "$DEMO/web.log" 2>&1 &
pids+=("$!")
wait_for curl -fs -o /dev/null http://127.0.0.1:18080/
latchet expose add 18080 --target 127.0.0.1:18080 --state-dir "$DEMO/alice"
latchet forward add 18081 alice:18080 --state-dir "$DEMO/bob"
curl -fsS http://127.0.0.1:18081/
```

Sample output:

```text
hello from Latchet
```

### 5. Stop and clean up

```sh
latchet down --state-dir "$DEMO/alice"
latchet down --state-dir "$DEMO/bob"
cleanup
trap - EXIT
unset LATCHET_JOIN
rm -r -- "${DEMO:?}"
```

## Upgrade the server

Upgrade nodes that run 0.2.3 or older first, by running the installer again
([Install a Latchet node](install.md)). These releases lose every connection that
uses the built-in relay when the server restarts with a new relay key, and get it
back only after the nodes at both ends are restarted or upgraded. Server releases
up to 0.2.5 create a new relay key at every start; later ones keep it in the data
directory.

Then [make a backup](#backup-and-restore) and start the new release on the same
data directory. With the container image:

```sh
docker pull ghcr.io/latchet-dev/latchet-server:0.2.8
docker stop latchet-server
docker rm latchet-server
docker run -d --name latchet-server --restart unless-stopped --network host \
    -v latchet-server-data:/data ghcr.io/latchet-dev/latchet-server:0.2.8
```

Nodes reconnect on their own. Upgrade standalone relays at the same time; they
keep their key.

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
| `relay.key` | Key of the built-in relay: 64 lowercase hex characters and one `\n`. Created on first start | `0600` |
| `server.json` | Server state JSON, including the active policy | `0600` |
| `audit.key` | PKCS#8 Ed25519 key that signs approval log checkpoints | `0600` |
| `audit-leaves.bin` | Approval log entries, appended in order | `0600` |
| `audit-checkpoint.txt` | Latest signed checkpoint of the approval log | `0600` |
| `server.lock` | Exclusive lock held by the running server | `0600` |
| `admin.sock` | Local administration Unix socket | `0600` |

The server refuses to start if the policy in `server.json` does not match its
recorded digest. Change policy only through the proposal and approval commands
(see [Policy guide](../reference/policy-guide.md)).

## When the approval log is full

The approval log holds at most 64 MiB, more than 400,000 entries. New persistent
children, such as the devices of a [gateway](gateway.md), are refused
with `resource_limit` once it is half full, and the server log says so. When it is
full, the server keeps running and you can still remove nodes, but policy applies,
tag changes and cross-organization records fail with `resource_limit` too. Start a
new log to continue:

1. Export the log and print its key. Keep both, because they prove the old
   entries.

   ```sh
   latchet-server --data /var/lib/latchet admin audit export --out old-log
   latchet-server --data /var/lib/latchet admin audit key
   ```

   The export fails while the full log still misses the entry of a removal. Go
   on in that case: the files you move in step 3 are the proof.

2. Stop the server cleanly, with `systemctl stop` or Ctrl-C, and let it exit.
   After a crash or a kill, the new log can repeat entries of the old one.
3. Move `audit.key`, `audit-leaves.bin` and `audit-checkpoint.txt` out of the data
   directory. Move all three, and keep them.
4. Start the server. It creates a log with a new key. The new log begins with the
   last policy approval again, if a policy was ever applied, and then the entries
   that were still waiting.
5. Give the new key from `admin audit key` to everyone who
   [verifies the log](../audit.md).

`audit-leaves.bin` and `audit-checkpoint.txt` are in the export format. To check
them with the old key, copy them into one directory as `leaves.bin` and
`checkpoint.txt`.

The new log does not hold the older entries. It can show the removal of a
persistent child whose admission is only in the old log, and
`admin cross-org list` no longer shows the cross-organization records made
before.

## Backup and restore

Create a consistent snapshot over the local administration socket:

```sh
latchet-server --data /var/lib/latchet admin backup --out backup.json
```

The bundle (mode `0600`) contains `server.json`, `policy.json`, `server.key`,
the approval log (`audit.key`, `audit-leaves.bin`, `audit-checkpoint.txt`), and
`server.key.next` when present. The built-in relay's `relay.key` is not
included: a server restored into an empty directory creates a new one. Protect
the bundle like `server.key`: anyone who can read it can operate as the control
server for the network.

Restore a data directory with the server stopped:

```sh
latchet-server restore --from backup.json --data /var/lib/latchet
```

A restore returns the network to the moment the backup was made. Before you
start the server, read
[What a restore brings back](../reference/cold-standby.md#what-a-restore-brings-back).
Take a new backup after `admin server-key rotate`, because an older one does not
hold the next key.

Pass `--force` to overwrite a non-empty directory. For cold-standby failover,
see [Running a standby control plane](../reference/cold-standby.md).

With Docker Compose, write the backup inside the data volume, which the server
can write to, then copy it to the host:

```sh
docker compose -f packaging/docker/compose.yml exec server latchet-server \
    --data /data admin backup --out /data/backup.json
docker compose -f packaging/docker/compose.yml cp server:/data/backup.json backup.json
```

To restore that file, stop the server, stream the file back into the volume so
that the server's user owns it, restore, and start again:

```sh
docker compose -f packaging/docker/compose.yml stop server
docker compose -f packaging/docker/compose.yml run --rm -T --entrypoint sh server \
    -c 'umask 077; cat > /data/restore.json' < backup.json
docker compose -f packaging/docker/compose.yml run --rm server \
    --data /data restore --from /data/restore.json --force
docker compose -f packaging/docker/compose.yml up -d server
```

The two copies left in the volume, `/data/backup.json` and `/data/restore.json`,
are as sensitive as the server key.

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
`admin policy apply <proposal-id> --yes-i-reviewed <proposal-id>`. A proposal
can be applied only while the policy it was made from is still in force: `admin
policy diff` makes the proposal of an approved request again from the current
policy, and any other change has to be proposed again. `deny`
notifies the requesting node with any optional `--note`. Every created request,
approval, and denial is appended to `access-requests-audit.jsonl` in the data
directory.
