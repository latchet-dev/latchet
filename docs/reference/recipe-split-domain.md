<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Recipe: the same domain on the public internet and in the private network

Make `api.example.com` reach one of your machines inside the network, while the
public internet still gets the public address. The certificate you already have
keeps working, and no member changes.

Adding a name changes what the name means on every member, so only an
administrator does it. An agent only uses the name.

## What the person does

In the panel (https://app.latchet.dev), open the network, select **Names**, and
select **Add name**. Enter `api.example.com` and list the target nodes (`web1`,
or up to 8 nodes such as `web1, web2`) or target tags (`web`).

To do the same through the REST API, use an API token with the `names:write`
scope. Set `ORG` and `NETWORK` to the organization and network IDs.

```sh
printf 'Authorization: Bearer %s\n' "$LATCHET_API_TOKEN" |
  curl -X POST -H @- \
  -H 'content-type: application/json' \
  "https://app.latchet.dev/api/v1/orgs/${ORG}/networks/${NETWORK}/names" \
  -d '{"name":"api.example.com","nodes":["web1"]}'
```

A wildcard with a leading `*.` (`*.dev.example.com`) covers `a.dev.example.com`,
`a.b.dev.example.com` and so on, but not `dev.example.com` itself. Edit or remove
a name under **Names**, or with `PATCH` or `DELETE` on
`/api/v1/orgs/<org>/networks/<network>/names/<name_id>`.

Only members that can reach the machine behind a name see the name. Everyone
else, including everyone outside the network, still gets the public address from
public DNS. You do not change the public record or run a split DNS server.

A name can also stand for a service. Add `postgres.latchet.internal` pointing at
`db1`, and members connect to `postgres`. To move the service, edit the name to
point at `db2`. Members change nothing, and the next new connection goes to
`db2`.

## What the code does

In a program that uses the library, give the name where a machine name would go:

```python
stream = await node.dial("api.example.com", 443)
```

The library resolves the name inside the network, so it never asks the public
DNS. A name that this member cannot see fails with the code `not_found`.

For browsers and command line tools without root or TUN, turn on the local proxy
with `latchet local-proxy on`. It sends private DNS names, including custom names,
through Latchet and connects public hosts directly (see
[Browser access](browser-access.md)).

With `--tun --dns` on a machine, any program resolves the name directly:

```sh
getent hosts api.example.com      # a private address on a member that can reach it
curl https://api.example.com/     # the same certificate as on the internet
```

`curl` works with your public certificate because the name, the certificate and
the port are the same as on the internet. Only the path to the machine is
private.

The address `getent` prints is local to this host; do not copy it to another
machine. `dig` and `nslookup` may not see the name, so check with `getent` or
`curl`.

## Things that surprise people

- Do not name a two-label domain such as `example.com`. It hands every name under
  it to the private resolver, so `www.example.com` stops working on members.
  Name `api.example.com` instead.
- A machine without a per-domain resolver (systemd-resolved, NetworkManager in
  its dnsmasq mode, or OpenWrt's dnsmasq) only gets the exact names in its hosts
  file, and wildcards do not resolve. `latchet doctor` says so. Use the library
  or the proxy, or start with `--dns=resolv-conf`.
- Docker containers cannot see the host's resolver. Start the daemon with
  `--dns --dns-listen 172.17.0.1:53` (the bridge address). Then make that address
  the only server in `/etc/docker/daemon.json`: `{"dns": ["172.17.0.1"]}`. Other
  names still go to the host's own name servers. For CoreDNS use
  `forward api.example.com 172.17.0.1`. A program in the container that uses the
  library or the proxy needs none of this.
- Browsers with their own DNS over HTTPS ("secure DNS") skip the system resolver
  and cannot see the name. Turn that setting off for the browser.
- If a route also covers the name as a host name, the name wins.

## Self-hosted

On a self-hosted server, manage custom names on the administration machine (see
[Operate a Latchet server](../operator/server.md)):

```sh
latchet-server --data /var/lib/latchet admin name add api.example.com --node web1
latchet-server --data /var/lib/latchet admin name list
latchet-server --data /var/lib/latchet admin name remove api.example.com
```

Pass `--node` multiple times (up to 8) or `--tag web` to target a tag.
