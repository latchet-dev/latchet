# Put devices that cannot run Latchet on your network

`latchet-gateway` runs on a Linux host on your local network and gives each
device there a node of its own, with its own name, tags and access rules. Your
other nodes reach it by name from anywhere. Two kinds of devices can use it:

| Device | What changes on it | How the gateway knows it |
|---|---|---|
| [Printers, cameras and other machines](#printers-cameras-and-other-machines) | Nothing | By its address on the local network |
| [Microcontrollers](#microcontrollers) with your own firmware | The firmware speaks a small TLS 1.3 protocol | By a key of its own |

One gateway serves both, up to 256 devices. Two offices can both use
`10.0.1.0/24`: peers use names, not the addresses behind a gateway. For a whole
subnet, or for any port, run a [router node](../reference/recipe-router.md)
instead.

The gateway holds the keys of its devices' nodes and sees their traffic. Run it
on a host you control. See the
[threat model](../threat-model.md#64-a-compromised-mcu-gateway).

## 1. Install the gateway

On an x64 or ARM64 Linux host, download the gateway and unpack it. The third
command must print `OK`. To check the signature as well, see
[Verify a release package](../verify.md).

```sh
arch=$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
curl -fsSLO "https://get.latchet.dev/latchet-gateway-linux-$arch.tar.gz"
curl -fsSL https://get.latchet.dev/SHA256SUMS | grep "gateway-linux-$arch" | sha256sum -c
sudo tar --no-same-owner -xzf "latchet-gateway-linux-$arch.tar.gz" -C /usr/local/bin
```

To upgrade later, run the same commands and restart the gateway.

On other architectures, build it from the
[source repository](https://github.com/latchet-dev/latchet) with
`cargo build --release -p latchet-gateway`.

## 2. Create the gateway's join key

In the panel, open your network, then **Join keys** > **New key**. Set
**Tags** to `gateway`. Under **Advanced: node lifetime and options**:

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

The key is needed for the first start only.

```sh
sudo install -d -m 700 -o "$USER" /var/lib/latchet-gateway
export LATCHET_GATEWAY_STATE_DIR=/var/lib/latchet-gateway
export LATCHET_JOIN='PASTE_KEY_HERE'
latchet-gateway run
```

For microcontrollers, add the [address they connect to](#open-a-port-for-them).
Without it the gateway opens no port on the local network for devices. Like every
Latchet node, the gateway's node and each device's node also use a UDP port for
their connections to peers.

The gateway stays in the foreground. Run the commands below in a second terminal
on the same host, as the same user, and set `LATCHET_GATEWAY_STATE_DIR` there too.
Every command takes `--json`.

## 4. Start the gateway with the host

Without the gateway, its devices are offline. To let systemd run it, stop the one
in the terminal and create `/etc/systemd/system/latchet-gateway.service` with
your user:

```ini
[Unit]
Description=Latchet gateway
Wants=network-online.target
After=network-online.target

[Service]
User=YOUR_USER
ExecStart=/usr/local/bin/latchet-gateway --state-dir /var/lib/latchet-gateway run
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
```

```sh
sudo systemctl daemon-reload
sudo systemctl enable --now latchet-gateway
```

It needs no join key here, because it joined before. If you pass `--listen` for
microcontrollers, add it after `run`.

## Printers, cameras and other machines

### Add a machine

Give the machine a fixed address first, on the machine itself or in your
router's DHCP settings. Then add it with a name, a tag and the ports peers may
reach, at most 4:

```sh
latchet-gateway add printer-1 10.0.1.23 --tag device --publish tcp:9100
latchet-gateway devices
```

The address has to be in a subnet of the gateway host. The machine is now under
**Nodes** in the panel, and its details name the gateway that added it.

Then open **Access** in the panel, choose **Allow access**, and set **Who** to
the people or nodes that print, **Can reach** to `printer-1` and **On ports** to
`9100`. If your network has a rule that lets every node reach every other one,
the new machine is covered by it as well.

UDP and broadcasts are not carried, so a computer does not find the printer by
itself. Add the printer there by its name and port.

### Let the machine reach a node

Skip this for a printer. A video recorder or a controller may have to send data
to one of your nodes. `--forward` opens a port on the gateway host for it, at most
4 for each machine:

```sh
latchet-gateway add recorder-1 10.0.1.40 --tag device --forward tcp:5432=db:5432
```

1. On the recorder, enter the address the gateway prints, such as
   `10.0.1.10:5432`.
2. On `db`, publish the port with `latchet expose add 5432`.
3. Allow access, with **Who** set to `recorder-1`, **Can reach** to `db` and **On
   ports** to `5432`.
4. If the gateway host has a firewall, let the recorder in on the port there.

The node `db` sees `recorder-1`, not the gateway. The gateway refuses every other
machine that connects to the port. The recorder needs an IPv4 address.

A machine that has ports of its own takes `--publish` and `--forward` together.

### What identifies the machine

The machine has no key, so its address is all the gateway knows about it:

- Whoever takes over that address on the local network receives what is sent to
  `printer-1`.
- The gateway remembers the network card of the first machine that uses a
  forward, and refuses another one that is given the same address later. Someone
  who copies the address of the card too gets the access of `recorder-1`. Allow it
  only the ports it needs.
- Never add the address of a router. Every machine behind it would get the same
  access. A Wi-Fi repeater that replaces the machines' card addresses with its own
  has the same effect on what the gateway can tell apart.
- Between the gateway and the machine, traffic is as it is on your local network
  now. Latchet encrypts it from the gateway to the other node.

The gateway connects to a machine only when a peer does, and listens only for
machines that have a forward. It checks every 10 seconds that the address is
still in its own network. When it is not, the gateway stops serving the machine
and ends its open connections.

### Change a machine

To give a machine another address, other ports or other forwards, use `change`.
Its node and the access rules that name it stay. `--publish` replaces all ports,
`--no-publish` takes the ports away, `--forward` replaces all forwards, and
`--no-forward` takes the forwards away. A machine keeps at least one port or
forward; use `forget` to drop it. Open connections that this no longer covers
end.

```sh
latchet-gateway change printer-1 --address 10.0.1.24
```

## Microcontrollers

The firmware has to speak the protocol of the
[MCU gateway specification](../spec/mcu-gateway.md).
[`examples/mcu-device`](https://github.com/latchet-dev/latchet/tree/main/examples/mcu-device)
is a client in C to start from.

### Open a port for them

Stop the gateway and start it with the address the devices will connect to:

```sh
latchet-gateway run --listen 10.0.1.10:7443
```

`--listen` takes one address of this host, not `0.0.0.0` or `::`. On a private
address, only machines in the same subnet may connect. To name other ranges
instead, pass `--from`, once for each, such as `--from 10.0.2.0/24`. A public
address needs `--from`. Anyone the gateway lets connect can try a TLS handshake.
Only devices you approved get further. A new device gets as far as asking, and
only while claim mode is open.

### Flash the gateway key

```sh
latchet-gateway key
```

This prints the gateway's public key (SubjectPublicKeyInfo DER, 91 bytes, in
hex) and its fingerprint. Put the key into the firmware. A device without it
remembers the first gateway it reaches. If the claim codes differ, reset the
device.

### Approve a device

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

A device can reach and be reached only where an access rule allows it. To let
`sensor-1` send to port 8000 of the node `api`, open **Access** in the panel,
choose **Allow access**, and set **Who** to `sensor-1`, **Can reach** to `api` and
**On ports** to `8000`. A rule for the tag `device` covers every device, also those
you add later.

If your network has a rule that lets every node reach every other one, new
devices are covered by it as well. Remove that rule first.

## When something is wrong

`devices` shows `ready` for a device the gateway serves. A machine added by its
address is `ready` even when it is off; peers then get an error when they connect.
Under a machine with forwards, `devices` also shows why the last connection
failed.

A device whose node stopped is `failed`, with an error code. The gateway tries
again by itself, except for a node that was removed from the network or expired.
`server_key_changed` means that something with another key answered at the
server's address. If it stays, find out why: the gateway connects only to a server
with the key it knows.

| Code | Cause | Fix |
|---|---|---|
| `gateway_not_ready` | The gateway is still connecting | Try again in a few seconds. If it stays, look at the gateway's output. |
| `delegation_denied` | The gateway's join key does not allow lasting sub-nodes, or was revoked | Create a key as in step 2, remove the gateway's node, and start the gateway with the new key and an empty state directory. |
| `delegation_limit` | The gateway has as many devices as **Maximum sub-nodes** allows | Remove a device you no longer use. |
| `name_taken` | Another device of this gateway has the name, or an access rule still names a device you removed | Choose another name, or remove the rule under **Access**. |
| `already_added`, `already_approved` | The address or the name was added before | Run `devices` to see it. To give a machine another address or other ports, use `change`. |
| `address_not_local` | The address is in none of this host's subnets | Run the gateway on a host in the machine's subnet. |
| `address_is_this_host` | The address belongs to the gateway host | To publish a service of this host, run Latchet on it. |
| `address_not_allowed` | The address is loopback, link-local, multicast, or the first or last of its subnet | Use the machine's own address on the local network. |
| `policy_denied`, `not_found` | No access rule lets the machine reach the target of its forward, or no node has that name | Check the name, and allow the access under **Access**. |
| `machine_changed` | Another machine has the address and tried to use its forward | If you replaced the machine, run `latchet-gateway change recorder-1 --address 10.0.1.40`. If not, find out which one has the address: the gateway's output names both network cards. |
| `machine_unknown` | The gateway could not find out the network card of the machine | Connect the machine to the same local network as the gateway, not behind a router. |
| `port_in_use` | Another program on the gateway host uses the port of a forward | Give the forward another port. |
| `listen_failed` | The gateway may not open the port of a forward | Choose a port above 1023, or run the gateway as root. |

If a node that is not one of this gateway's devices has the name, the new device
gets a number after it, such as `sensor-1-2`, and the gateway says so. Rules for
`sensor-1` do not apply to it.

## Remove a device

In the panel, open the device under **Nodes** and choose **Remove**. That is
enough: the gateway then stops serving it and deletes its keys.

`latchet-gateway forget sensor-1` works from the gateway side. It drops the
device there, and its node stays in the network until you remove it in the
panel. It prints the start of the node's key, when it knows it. The panel shows
the same characters as the **Node ID**, so you can check that you remove the
right one.

A new device does not inherit the rules of a removed one. While an access rule
still names `printer-1`, adding a device with that name fails with `name_taken`.
Under **Access**, remove the rules that name it, then add the device again.

To stop a gateway from adding devices and keep the ones it has, open its key
under **Join keys** in the panel and choose **Revoke**.

Removing the gateway node removes all of its device nodes. If you no longer trust
the gateway host, remove the gateway node, not single devices.

## Self-hosted

A locked network cannot use a gateway yet. On your own
[server](server.md), create the join key with:

```sh
latchet-server --data /var/lib/latchet admin key create --tags gateway \
    --delegable-tags device --delegable-max-ttl 10m \
    --delegable-max-children 32 --delegable-persistent --yes-delegable
```

After the first key with `--delegable-persistent`, the server cannot go back to
0.2.7, except from a [backup](server.md#backup-and-restore) made before.

A network made by `latchet-server init` starts with one rule that lets every
node reach every published port. Replace it before you add the first device.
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

A device whose name is still in an access rule is added with a number, such as
`printer-1-2`, instead of failing. To use the old name, take it out of the rules,
remove `printer-1-2`, and add the device again.

Restoring a server backup removes the devices added after the backup: the gateway
deletes their keys, even if it was stopped during the restore. Add them again.
