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

## 1. Build the gateway

There is no release package yet. Build it from the source repository:

```sh
git clone https://github.com/latchet-dev/latchet
cd latchet
cargo build --release -p latchet-gateway
sudo install target/release/latchet-gateway /usr/local/bin/
```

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
export LATCHET_GATEWAY_STATE_DIR=/var/lib/latchet-gateway
export LATCHET_JOIN='PASTE_KEY_HERE'
latchet-gateway run
```

The gateway opens no port on the local network for this. Run the commands below on
the same host, as the same user, with the same `LATCHET_GATEWAY_STATE_DIR`.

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

## What identifies the machine

The machine has no key, so its address is all the gateway knows about it:

- Whoever takes over that address on the local network receives what is sent to
  `printer-1`.
- Between the gateway and the machine, traffic is as it is on your local network
  now. Latchet encrypts it from the gateway to the other node.
- The gateway holds the keys of these nodes and sees their traffic. Run it on a
  host you control.

The gateway connects to a machine only when a peer does. It checks every few
seconds that the address is still in its own network, and stops serving the
machine when it is not.

## When something is wrong

`devices` shows `ready` for a machine that is served, also when the machine
is off. Peers then get an error when they connect.

| Code | Cause | Fix |
|---|---|---|
| `address_not_local` | The address is in none of this host's subnets | Run the gateway on a host in the machine's subnet. |
| `address_is_this_host` | The address belongs to the gateway host | To publish a service of this host, run Latchet on it. |
| `already_added` | The address was added before | Run `devices` to see its name. |
| `delegation_denied` | The gateway's join key does not allow lasting sub-nodes, or was revoked | Create a key as in step 2, remove the gateway's node, and start the gateway with the new key and an empty state directory. |
| `delegation_limit` | The gateway has as many nodes as **Maximum sub-nodes** allows | Remove one you no longer use. |

## Change or remove a machine

To give a machine another address or other ports, use `change`. Its node and the
access rules that name it stay. `--publish` replaces all ports.

```sh
latchet-gateway change printer-1 --address 10.0.1.24
```

In the panel, open the machine under **Nodes** and choose **Remove**. The
gateway then stops serving it. Removing the gateway node removes all of its
machines.

A new machine does not inherit the rules of a removed one. While an access rule
still names `printer-1`, a machine added with that name becomes `printer-1-2`.
Take the old name out of the rules first.

UDP and broadcasts are not carried, so a computer does not find the printer by
itself. Add the printer there by its name and port. The machine cannot open connections to
your nodes through its own node. For that, use a
[forward for other machines](../reference/cli.md#forwards-for-other-machines-on-the-local-network).

## Self-hosted

On your own [server](server.md), create the join key with the command in
[the microcontroller guide](mcu-gateway.md#self-hosted).
