# Put printers, cameras and other machines on your network

Some machines cannot run Latchet: printers, video recorders, industrial
controllers. `latchet-gateway` runs on a Linux host in the same subnet and gives
each of them a node of its own, with its own name, tags and access rules. Your
other nodes then print to `printer-1:9100` from anywhere, and nothing changes on
the printer.

Two offices can both use `10.0.1.0/24`. Peers use names, not the addresses
behind a gateway.

For a whole subnet, or for any port, run a
[router node](../reference/recipe-router.md) instead. For
microcontrollers with your own firmware, see
[microcontrollers](mcu-gateway.md).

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
**Tags** to `gateway`. Under **Advanced: node lifetime and options**:

| Field | Value |
|---|---|
| **Allow sub-credentials** | on |
| **Sub-credential tags** | `device`, the tag your machines get |
| **Maximum sub-credential lifetime** | 10 minutes |
| **Maximum sub-nodes** | the most machines this gateway serves, up to 256 |
| **Keep sub-nodes that go offline** | on |

Leave **Ephemeral nodes only** off. Each machine counts as one node of your
organization.

## 3. Start the gateway

The key is needed for the first start only.

```sh
sudo install -d -m 700 -o "$USER" /var/lib/latchet-gateway
export LATCHET_GATEWAY_STATE_DIR=/var/lib/latchet-gateway
export LATCHET_JOIN='PASTE_KEY_HERE'
latchet-gateway run
```

The gateway stays in the foreground and opens no port on the local network for
devices. Run the commands below in a second terminal on the same host, as the same
user, and set `LATCHET_GATEWAY_STATE_DIR` there too.

Without the gateway, its machines are offline. To start it with the host, see
[Start the gateway with the host](mcu-gateway.md#7-start-the-gateway-with-the-host),
and leave out `--listen`.

## 4. Add a machine

Give the machine a fixed address first, on the machine itself or in your
router's DHCP settings. Then add it with a name, a tag and the ports peers may
reach, at most 4:

```sh
latchet-gateway add printer-1 10.0.1.23 --tag device --publish tcp:9100
latchet-gateway devices
```

The address has to be in a subnet of the gateway host. The machine is now under
**Nodes** in the panel, and its details name the gateway that added it.

## 5. Allow access

Open **Access** in the panel, choose **Allow access**, and set **Who** to the
people or nodes that print, **Can reach** to `printer-1` and **On ports** to
`9100`. If your network has a rule that lets every node reach every other one,
the new machine is covered by it as well.

## 6. Let the machine reach a node

Skip this for a printer. A video recorder or a controller may have to send data
to one of your nodes. `--forward` opens a port on the gateway host for it, at most
4 for each machine:

```sh
latchet-gateway add recorder-1 10.0.1.40 --tag device --forward tcp:5432=db:5432
```

The gateway prints the address to enter on the recorder, such as
`10.0.1.10:5432`. Then allow access, with **Who** set to `recorder-1`, **Can
reach** to `db` and **On ports** to `5432`. On `db`, publish the port with
`latchet expose add 5432`. If the gateway host has a firewall, let the recorder
in on the port there. The node `db` sees `recorder-1`, not the
gateway. The gateway refuses every other machine that connects to the port.

A machine that has ports of its own takes `--publish` and `--forward` together.
For one you added before, use `change`.

## What identifies the machine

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
- The gateway holds the keys of these nodes and sees their traffic. Run it on a
  host you control.

The gateway connects to a machine only when a peer does, and listens only for
machines that have a forward. It checks every 10
seconds that the address is still in its own network. When it is not, the gateway
stops serving the machine and ends its open connections.

## When something is wrong

`devices` shows `ready` for a machine that is served, also when the machine
is off. Peers then get an error when they connect. Under a machine with forwards
it also shows why the last connection failed, such as `policy_denied` or
`not_found` when no access rule allows it.

| Code | Cause | Fix |
|---|---|---|
| `address_not_local` | The address is in none of this host's subnets | Run the gateway on a host in the machine's subnet. |
| `address_is_this_host` | The address belongs to the gateway host | To publish a service of this host, run Latchet on it. |
| `address_not_allowed` | The address is loopback, link-local, multicast, or the first or last of its subnet | Use the machine's own address on the local network. |
| `already_added`, `already_approved` | The address or the name was added before | Run `devices` to see it. To give it another address or other ports, use `change`. |
| `machine_changed` | Another machine has the address and tried to use its forward | If you replaced the machine, run `latchet-gateway change recorder-1 --address 10.0.1.40`. If not, find out which one has the address: the gateway's output names both network cards. |
| `machine_unknown` | The gateway could not find out the network card of the machine | Connect the machine to the same local network as the gateway, not behind a router. |
| `port_in_use` | Another program on the gateway host uses the port of a forward | Give the forward another port. |
| `listen_failed` | The gateway may not open the port of a forward | Choose a port above 1023, or run the gateway as root. |
| `gateway_not_ready` | The gateway is still connecting | Try again in a few seconds. If it stays, look at the gateway's output. |
| `name_taken` | Another node has the name, or an access rule still names a machine you removed | Choose another name, or remove the rule under **Access**. |
| `delegation_denied` | The gateway's join key does not allow lasting sub-nodes, or was revoked | Create a key as in step 2, remove the gateway's node, and start the gateway with the new key and an empty state directory. |
| `delegation_limit` | The gateway has as many nodes as **Maximum sub-nodes** allows | Remove one you no longer use. |

## Change or remove a machine

To give a machine another address, other ports or other forwards, use `change`.
Its node and the access rules that name it stay. `--publish` replaces all ports,
`--forward` all forwards, and `--no-forward` takes the forwards away. Open
connections that this no longer covers end.

```sh
latchet-gateway change printer-1 --address 10.0.1.24
```

In the panel, open the machine under **Nodes** and choose **Remove**. The
gateway then stops serving it. Removing the gateway node removes all of its
machines.

A new machine does not inherit the rules of a removed one. While an access rule
still names `printer-1`, adding a machine with that name fails with `name_taken`.
Under **Access**, remove the rules that name it, then add the machine again.

UDP and broadcasts are not carried, so a computer does not find the printer by
itself. Add the printer there by its name and port. A machine that connects to a
forward needs an IPv4 address.

## Self-hosted

On your own [server](server.md), create the join key with the command in
[the microcontroller guide](mcu-gateway.md#self-hosted).

A machine whose name is still in an access rule is added as `printer-1-2` there
instead of failing. To use the old name, take it out of the rules, remove
`printer-1-2`, and add the machine again.
