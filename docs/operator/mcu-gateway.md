# Put microcontrollers on your network

A microcontroller cannot run a Latchet node. `latchet-mcu-gateway` runs on a
Linux host on the same local network and gives each device a node of
its own, with its own name, tags, published ports and access rules. The device
speaks a small TLS 1.3 protocol to the gateway, described in the
[MCU gateway specification](../spec/mcu-gateway.md). You need firmware that
speaks it.

The gateway holds the keys of every device's node and sees their traffic. Run
it on a host you control. See the
[threat model](../threat-model.md#64-a-compromised-mcu-gateway).

A locked network does not support a gateway.

## Build

There is no release package yet. Build it from the source repository:

```sh
cargo build --release -p latchet-mcu-gateway
```

## Start the gateway

On the server, create a join key that may make device nodes. `device` is the
tag your devices get. The child limit is the most devices this gateway serves.

```sh
latchet-server --data /var/lib/latchet admin key create --tags gateway \
    --delegable-tags device --delegable-max-ttl 10m \
    --delegable-max-children 32 --delegable-persistent --yes-delegable
```

After the first key with `--delegable-persistent`, the server cannot go back to
0.2.7, except from a [backup](server.md#backup-and-restore) made before.

On the gateway host, put the key in `LATCHET_JOIN` and start the gateway with
the address devices will connect to. The key is needed for the first start only.

```sh
latchet-mcu-gateway run --state-dir /var/lib/latchet-mcu --listen 192.0.2.10:7443 --max-devices 32
```

`--listen` is the only port the gateway opens for devices. Anyone who can reach
it can try a TLS handshake. Only devices you approved get further. A new device
gets as far as asking, and only while claim mode is open. Like every Latchet
node, the gateway's node and each device's node also use a UDP port for their
connections to peers.

## Memory and device limit

Each approved device runs its own Latchet node inside the gateway process.
Budget 2 MiB of resident memory per extra device (the lab memory gate ceiling),
plus about 20–30 MiB for the gateway process and its own node, and leave room
for the operating system.

Pass `--max-devices N` (1 to 256, default 256) to `latchet-mcu-gateway run` to
cap how many devices the gateway approves. Approvals past the cap fail with
`limit_reached`. Match `--delegable-max-children` on the join key if you want
the server to enforce the same limit. The gateway also scales its startup
open-file-descriptor warning to `--max-devices`.

| Host RAM | Recommended `--max-devices` | Notes |
|---|---|---|
| 64 MiB | `8` | Up to ~16 MiB for device nodes, leaving room for the base process and OS. |
| 128 MiB | `32` | Up to ~64 MiB for device nodes, plus base process and OS headroom. |
| 256 MiB | `96` | Up to ~192 MiB for device nodes, plus base process and OS headroom. |

Run the commands below on the same host, as the same user.

## Flash the gateway key

```sh
latchet-mcu-gateway key --state-dir /var/lib/latchet-mcu
```

This prints the gateway's public key (SubjectPublicKeyInfo DER, 91 bytes, in
hex) and its fingerprint. Put the key into the firmware. A device without it
remembers the first gateway it reaches. If the claim codes differ, reset the
device.

## Approve a device

A network made by `latchet-server init` starts with one rule that lets every
node reach every published port. A new device would be reachable by all of them.
Replace that rule before you approve the first device. `admin policy show`
prints the rules in force. Put the rules you want into `policy.json`. This file
allows nothing:

```json
{"rules":[],"tests":[],"endpoints":[]}
```

The second command prints the number of the proposal. Use it in the third.

```sh
latchet-server --data /var/lib/latchet admin policy show
latchet-server --data /var/lib/latchet admin policy propose policy.json
latchet-server --data /var/lib/latchet admin policy apply 1 --yes-i-reviewed 1
```

Open claim mode, for at most 10 minutes, and power on the device.

```sh
latchet-mcu-gateway claim open --for 5m --state-dir /var/lib/latchet-mcu
latchet-mcu-gateway devices --state-dir /var/lib/latchet-mcu
```

Compare the code in the list with the one the device shows. If they differ, do
not approve it. If they match, approve it with a name, a tag and the ports it
serves, at most 4:

```sh
latchet-mcu-gateway approve ABCD-EFGH-JKLM-NPQR --name sensor-1 --tag device --publish tcp:80 --state-dir /var/lib/latchet-mcu
latchet-mcu-gateway claim close --state-dir /var/lib/latchet-mcu
```

The device now has a node. With the starting rule replaced, nothing can reach
it, and it can reach nothing, until an access rule says so. For example, to let it send to port 8000 of the node
`api`, apply a policy with the rule
`{"src":["node:sensor-1"],"dst":["node:api"],"ports":["tcp:8000"]}`. See
[how to write a policy](../reference/policy-guide.md).

`devices` shows `ready` for a device whose node runs. It shows `failed` with an
error code for one whose node stopped. It also says when the gateway's own node
is not running. The gateway tries again by itself, except for a node the server
removed or let expire. `server_key_changed` means that something with another
key answered at the server's address. If it stays, find out why: the gateway
connects only to a server with the key it knows.

## Remove a device

Removing the node on the server is enough. The gateway then deletes the
device's keys.

```sh
latchet-server --data /var/lib/latchet admin node remove sensor-1
```

`forget` does it from the gateway side. It drops the device here and prints the
command above. It does not remove the node. It also prints the start of the
device's node key, when it knows it. Before you remove the node, compare it with
the key that `admin node list` shows next to that name:

```sh
latchet-server --data /var/lib/latchet admin node list
```

```sh
latchet-mcu-gateway forget sensor-1 --state-dir /var/lib/latchet-mcu
```

Removing the gateway node removes all of its device nodes. If you no longer trust
the gateway host, remove the gateway node, not single devices.

Every command takes `--json`.
