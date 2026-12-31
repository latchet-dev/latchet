# Put microcontrollers on your network

A microcontroller cannot run a Latchet node. `latchet-gateway` runs on a
Linux host on the same local network and gives each device a node of
its own, with its own name, tags, published ports and access rules. The device
speaks a small TLS 1.3 protocol to the gateway, described in the
[MCU gateway specification](../spec/mcu-gateway.md). You need firmware that
speaks it. [`examples/mcu-device`](https://github.com/latchet-dev/latchet/tree/main/examples/mcu-device)
is a client in C to start from.

The gateway holds the keys of every device's node and sees their traffic. Run
it on a host you control. See the
[threat model](../threat-model.md#64-a-compromised-mcu-gateway).

## 1. Install the gateway

On an x64 or ARM64 Linux host, download the gateway and unpack it. The third
command must print `OK`. To check the signature as well, see
[Verify a release package](../verify.md).

```sh
arch=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
curl -fsSLO "https://get.latchet.dev/latchet-gateway-linux-$arch.tar.gz"
curl -fsSL https://get.latchet.dev/SHA256SUMS | grep "gateway-linux-$arch" | sha256sum -c
sudo tar -xzf "latchet-gateway-linux-$arch.tar.gz" -C /usr/local/bin
```

To upgrade later, run the same commands and restart the gateway.

On other architectures, build it from the
[source repository](https://github.com/latchet-dev/latchet) with
`cargo build --release -p latchet-gateway`.

## 2. Create the gateway's join key

In the panel, open your network, then **Join keys** > **New key**. Set
**Tags** to `mcu-gateway`. Under **Advanced: node lifetime and options**:

| Field | Value |
|---|---|
| **Allow sub-credentials** | on |
| **Sub-credential tags** | `device`, the tag your devices get |
| **Maximum sub-credential lifetime** | 10 minutes |
| **Maximum sub-nodes** | the most devices this gateway serves, up to 256 |
| **Keep sub-nodes that go offline** | on |

Leave **Ephemeral nodes only** off. Each device counts as one node of your
organization.

## 3. Start the gateway

On the gateway host, put the key in `LATCHET_JOIN` and start the gateway with
the address devices will connect to. The key is needed for the first start only.

```sh
sudo install -d -m 700 -o "$USER" /var/lib/latchet-gateway
export LATCHET_GATEWAY_STATE_DIR=/var/lib/latchet-gateway
export LATCHET_JOIN='PASTE_KEY_HERE'
latchet-gateway run --listen 10.0.1.10:7443
```

`--listen` is the only port the gateway opens for devices. It takes one address
of this host, not `0.0.0.0` or `::`. On a private address, only machines in the
same subnet may connect. To name other ranges instead, pass `--from`, once for
each, such as `--from 10.0.2.0/24`. A public address needs `--from`. Anyone the
gateway lets connect can try a TLS handshake. Only devices you approved get
further. A new device gets as far as asking, and only while claim mode is open.
Like every Latchet node, the gateway's node and each device's node also use a UDP
port for their connections to peers.

The gateway stays in the foreground. Run the commands below in a second terminal
on the same host, as the same user, and set `LATCHET_GATEWAY_STATE_DIR` there too.

## 4. Flash the gateway key

```sh
latchet-gateway key
```

This prints the gateway's public key (SubjectPublicKeyInfo DER, 91 bytes, in
hex) and its fingerprint. Put the key into the firmware. A device without it
remembers the first gateway it reaches. If the claim codes differ, reset the
device.

## 5. Approve a device

Open claim mode, for at most 10 minutes, and power on the device.

```sh
latchet-gateway claim open --for 5m
latchet-gateway devices
```

Compare the code in the list with the one the device shows. If they differ, do
not approve it. If they match, approve it with a name, a tag and the ports it
serves, at most 4:

```sh
latchet-gateway approve ABCD-EFGH-JKLM-NPQR --name sensor-1 --tag device --publish tcp:80
latchet-gateway claim close
```

The device now has a node. It is under **Nodes** in the panel, and its details
name the gateway that added it.

## 6. Allow access

A device can reach and be reached only where an access rule allows it. To let
`sensor-1` send to port 8000 of the node `api`, open **Access** in the panel,
choose **Allow access**, and set **Who** to `sensor-1`, **Can reach** to `api` and
**On ports** to `8000`. A rule for the tag `device` covers every device, also those you
approve later.

If your network has a rule that lets every node reach every other one, new
devices are covered by it as well. Remove that rule first.

## 7. Start the gateway with the host

Without the gateway, its devices are offline. To let systemd run it, stop the one
in the terminal and create `/etc/systemd/system/latchet-gateway.service`, with
your user and your address:

```ini
[Unit]
Description=Latchet gateway
Wants=network-online.target
After=network-online.target

[Service]
User=YOUR_USER
ExecStart=/usr/local/bin/latchet-gateway --state-dir /var/lib/latchet-gateway run --listen 10.0.1.10:7443
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now latchet-gateway
```

It needs no join key here, because it joined before.

## When something is wrong

`devices` shows `ready` for a device whose node runs. It shows `failed` with an
error code for one whose node stopped. It also says when the gateway's own node
is not running. The gateway tries again by itself, except for a node that was
removed from the network or expired. `server_key_changed` means that something with another
key answered at the server's address. If it stays, find out why: the gateway
connects only to a server with the key it knows.

| Code when approving | Cause | Fix |
|---|---|---|
| `delegation_denied` | The gateway's join key does not allow lasting sub-nodes, or was revoked | Create a key as in step 2, remove the gateway's node, and start the gateway with the new key and an empty state directory. |
| `delegation_limit` | The gateway has as many devices as **Maximum sub-nodes** allows | Remove a device you no longer use. |
| `name_taken` | Another device of this gateway has the name | Choose another name. |

If another node has the name, or an access rule still names it, the device gets a
number after it, such as `sensor-1-2`, and `approve` says so. Rules for `sensor-1`
do not apply to it.

## Remove a device

In the panel, open the device under **Nodes** and choose **Remove**. That
is enough: the gateway then deletes the device's keys.

`latchet-gateway forget sensor-1` works from the gateway side. It drops the
device there, and its node stays in the network until you remove it in the
panel. It prints the start of the node's key, when it knows it. The panel shows
the same characters as the **Node ID**, so you can check that you remove the
right one.

To stop a gateway from adding devices and keep the ones it has, open its key
under **Join keys** in the panel and choose **Revoke**.

Removing the gateway node removes all of its device nodes. If you no longer trust
the gateway host, remove the gateway node, not single devices.

Every command takes `--json`.

## Self-hosted

A locked network cannot use a gateway yet. On your own
[server](server.md), create the join key with:

```sh
latchet-server --data /var/lib/latchet admin key create --tags mcu-gateway \
    --delegable-tags device --delegable-max-ttl 10m \
    --delegable-max-children 32 --delegable-persistent --yes-delegable
```

After the first key with `--delegable-persistent`, the server cannot go back to
0.2.7, except from a [backup](server.md#backup-and-restore) made before.

A network made by `latchet-server init` starts with one rule that lets every
node reach every published port. Replace it before you approve the first device.
Put the rules you want into `policy.json`. The rule here lets `sensor-1` send to
port 8000 of the node `api`:

```json
{"rules":[{"src":["node:sensor-1"],"dst":["node:api"],"ports":["tcp:8000"]}],"tests":[],"endpoints":[]}
```

The first command prints the number of the proposal. Use it in the second.

```sh
latchet-server --data /var/lib/latchet admin policy propose policy.json
latchet-server --data /var/lib/latchet admin policy apply 1 --yes-i-reviewed 1
```

List and remove device nodes with:

```sh
latchet-server --data /var/lib/latchet admin node list
latchet-server --data /var/lib/latchet admin node remove sensor-1
```

Restoring a server backup removes the devices approved after the backup: the
gateway deletes their keys, even if it was stopped during the restore. Approve
them again.
