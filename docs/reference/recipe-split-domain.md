<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Recipe: the same domain on the public internet and in the private network

You have `api.example.com`. On the public internet it points at a public address.
Inside the network you want the same name to reach one of your machines, over the
encrypted connection, with the certificate you already have. This recipe does
that without changing any member.

Naming a machine is an administrator action. It changes what a name means on
members, so an agent does not add or edit custom names on its own. The agent's
part is to use the name.

## What the person does

In the panel (`https://app.latchet.dev`), open the network, select **Names**,
and select **Add name**. Enter `api.example.com` and list the target nodes
(`web1`, or up to 8 nodes such as `web1, web2`) or target tags (`web`).

You can also create the name through the REST API with an API token that has
the `names:write` scope:

```sh
curl -X POST -H "Authorization: Bearer $LATCHET_API_TOKEN" \
  -H 'content-type: application/json' \
  https://app.latchet.dev/api/v1/orgs/<org>/networks/<network>/names \
  -d '{"name":"api.example.com","nodes":["web1"]}'
```

A wildcard with a leading `*.` (`*.dev.example.com`) covers `a.dev.example.com`,
`a.b.dev.example.com` and so on, never `dev.example.com` itself. Edit or remove
a name under **Names** (or via `PATCH` / `DELETE` on
`/api/v1/orgs/<org>/networks/<network>/names/<name_id>`).

Only members that can reach the machine behind a name see the name. Members that
cannot reach the machine, and everyone outside the network, still get the public
address from public DNS. You do not change the public record or run a split DNS
server.

A name can also stand for a service: add `postgres.latchet.internal` pointing
at `db1` so `postgres` follows the service. To move the service, edit the name
under **Names** to point at `db2`. The members change nothing, and the next new
connection goes to `db2`.

## What the code does

In a program that uses the library, give the name where a machine name would go:

```python
stream = await node.dial("api.example.com", 443)
```

The library looks the name up in the network map first, so it never asks the
public DNS. A name that was not given to this member is an error with the code
`not_found`.

For browsers and command line tools without root or TUN, turn on the local proxy
(`latchet local-proxy on`); it routes private DNS names (including custom names)
through Latchet while connecting public hosts directly (see
[Browser access](browser-access.md)).

With `--tun --dns` on a machine, any program resolves the name directly:

```sh
getent hosts api.example.com      # a private address on a member that can reach it
curl https://api.example.com/     # the same certificate as on the internet
```

`curl` works with your public certificate because the program still believes it is
talking to `api.example.com`: the name, the certificate and the port are the same,
only the path to the machine is private.

The address printed by `getent` is local to this host; do not copy it to
another machine. `dig` and `nslookup` may not see the name; ask the system with `getent`
or `curl`.

## Things that surprise people

- A name with two labels, such as `example.com`, hands every name under it to the
  private resolver of the members that see it, so `www.example.com` stops working
  on them. Name `api.example.com`, not `example.com`.
- A machine that has no per-domain resolver (systemd-resolved, NetworkManager
  in its dnsmasq mode, or OpenWrt's dnsmasq) only gets the exact names in its hosts file.
  Wildcards do not resolve there. `latchet doctor` says so. Use the library or the
  proxy, or start with `--dns=resolv-conf`.
- Docker containers cannot see the host's resolver. Start the daemon with
  `--dns --dns-listen 172.17.0.1:53` (the bridge address) and give Docker the
  address as the only server in `/etc/docker/daemon.json`: `{"dns": ["172.17.0.1"]}`;
  names that are not the network's go on to the host's own name servers. For CoreDNS use
  `forward api.example.com 172.17.0.1`. A program inside the container that uses
  the library or the proxy needs none of this.
- Browsers that use their own DNS over HTTPS ("secure DNS") skip the system
  resolver and cannot see the private DNS name. Turn that setting off for the browser.
- If a name is also a host name a route covers, the name wins.

## Self-hosted

On a self-hosted server, manage custom names on the administration machine (see
[Operate a Latchet server](../operator/server.md)):

```sh
latchet-server --data /var/lib/latchet admin name add api.example.com --node web1
latchet-server --data /var/lib/latchet admin name list
latchet-server --data /var/lib/latchet admin name remove api.example.com
```

Pass `--node` multiple times (up to 8) or `--tag web` to target a tag.
