# Recipe: publish a private TCP or UDP service with your own nginx

Make a TCP or UDP service inside a private Latchet network, such as a game
server, reachable from the public internet. Public ingress on the hosted service
(https://app.latchet.dev) is HTTPS-only, so raw TCP and UDP go through your own
nginx and firewall on a machine that joins the network.

The network administrator reviews and applies each proposal. The operator
configures nginx and the firewall. Agents can draft changes for review.

## Architecture

Run a Latchet node on a machine you control that has a public IP (`edge`). Use
`latchet forward` on `edge` to bridge the private service onto `127.0.0.1`, and
run your own reverse proxy on `edge` to listen on the public interface:

```text
Public client -> nginx stream (public IP) -> latchet forward add (127.0.0.1)
              -> [Latchet tunnel] -> latchet expose add -> private service (127.0.0.1)
```

`latchet forward` listens on `127.0.0.1` only. Keep the loopback port used by
`latchet forward` different from the public port `nginx` binds on `0.0.0.0` (or
bind `nginx` to your specific public IP) so the two sockets do not collide.

## TCP example

This example publishes a private TCP service listening on `127.0.0.1:8080` on
node `app` and opens public TCP port `8443` on node `edge`.

### 1. Publish the port on the private node

Keep the service bound to `127.0.0.1:8080` on `app` and publish it to the
private network:

```sh
latchet expose add 8080 --target 127.0.0.1:8080 --json
```

### 2. Allow `edge` to reach `app:8080` in policy

A policy proposal replaces the whole policy document, so start from the current
policy. In the panel, open the
network and select **Access** → **Show the effective policy document**, or fetch
it with an API token. Set `ORG` and `NETWORK` to the organization and network IDs.

```sh
printf 'Authorization: Bearer %s\n' "$LATCHET_API_TOKEN" |
  curl -fsS -H @- \
  "https://app.latchet.dev/api/v1/orgs/${ORG}/networks/${NETWORK}/policy"
```

The policy is the `document` field of the response.

The starter rule allows every port, including TCP 22. Ask the administrator
to review existing traffic and replace that rule and its starter tests with
explicit rules and tests for the access the network needs. Keep other rules,
tests, routes and endpoints. Add the following entries if `edge` should have
access to TCP 8080 but not TCP 22 on `app`.

```json
// Add to "rules":
{"src": ["node:edge"], "dst": ["node:app"], "ports": ["tcp:8080"]}

// Add to "tests":
{"src": "node:edge", "dst": "node:app", "port": "tcp:8080", "expect": "allow"}
{"src": "node:edge", "dst": "node:app", "port": "tcp:22", "expect": "deny"}
```

Submit the updated document as a proposal in the panel (**Access**) or through
the REST API (`POST /api/v1/orgs/<org>/networks/<network>/proposals` with
`{"document": <policy>}`). Ask the administrator to review the diff and select **Approve and apply**.

### 3. Forward the port onto loopback on the public node

On `edge`, bind `127.0.0.1:18080` to `app:8080`:

```sh
latchet forward add 18080 app:8080 --json
```

The forward is saved on `edge` and comes back after a restart.

### 4. Configure `nginx` `stream` on the public node

Add a `stream` block to `/etc/nginx/nginx.conf` (requiring `nginx` built with
`--with-stream`, or the `libnginx-mod-stream` package on Debian/Ubuntu) with a
per-IP connection limit:

```nginx
stream {
    limit_conn_zone $binary_remote_addr zone=per_ip:10m;

    server {
        listen 8443;
        limit_conn per_ip 20;
        proxy_connect_timeout 5s;
        proxy_timeout 60s;
        proxy_pass 127.0.0.1:18080;
    }
}
```

Test and reload `nginx`:

```sh
nginx -t && nginx -s reload
```

### 5. Open the firewall port and test

Open only TCP `8443` on `edge`:

```sh
ufw allow 8443/tcp
```

From an external machine outside the private network, connect to `edge`'s
public IP on port `8443`:

```sh
curl -fsS http://<edge-public-ip>:8443/
# Or for a raw TCP service:
nc -vz <edge-public-ip> 8443
```

## UDP example

This example publishes a private UDP service (such as a game server) listening
on `127.0.0.1:27015` on node `app` and opens public UDP port `27015` on node
`edge`.

### 1. Publish the UDP port on the private node

```sh
latchet expose add 27015 --target 127.0.0.1:27015 --udp --json
```

### 2. Allow `udp:27015` in policy

Start from the current policy under **Access** in the panel (or `GET .../policy`).
If it still allows all traffic, ask the administrator to replace the starter
rule and its tests with explicit rules and tests for required traffic.
Keep other entries. Add these examples if `edge` should reach UDP 27015 but
not TCP 22 on `app`.

```json
// Add to "rules":
{"src": ["node:edge"], "dst": ["node:app"], "ports": ["udp:27015"]}

// Add to "tests":
{"src": "node:edge", "dst": "node:app", "port": "udp:27015", "expect": "allow"}
{"src": "node:edge", "dst": "node:app", "port": "tcp:22", "expect": "deny"}
```

Submit the updated document as a proposal in the panel (**Access**) or through
`POST .../proposals`. Ask the administrator to review the diff and select **Approve and apply**.

### 3. Forward UDP onto a distinct loopback port on the public node

Use a different loopback port (`17015`) than the public port (`27015`) so
`nginx` can bind `0.0.0.0:27015` without an address-in-use error:

```sh
latchet forward add 17015 app:27015 --udp --json
```

### 4. Add a UDP `server` block in `nginx` `stream`

```nginx
stream {
    server {
        listen 27015 udp;
        proxy_timeout 30s;
        proxy_pass 127.0.0.1:17015;
    }
}
```

Test and reload `nginx`, then open only UDP `27015` in the host firewall:

```sh
nginx -t && nginx -s reload
ufw allow 27015/udp
```

From an external machine, send a UDP datagram to `edge`:

```sh
printf 'hello\n' | nc -u -w 2 <edge-public-ip> 27015
```

## Preserving the real client IP (TCP only)

Without PROXY protocol, the private service sees `127.0.0.1` as the peer
address. To pass the external client's real IP to a PROXY-aware TCP backend on
`app:8081` through public port `8444` on `edge`:

1. Publish port `8081` on `app` with plain `latchet expose` (do **not** pass
   `--proxy-protocol`):

   ```sh
   latchet expose add 8081 --target 127.0.0.1:8081 --json
   ```

2. Start from the active policy under **Access** in the panel (or `GET .../policy`),
   add `{"src": ["node:edge"], "dst": ["node:app"], "ports": ["tcp:8081"]}` and
   allow/deny tests, submit the proposal, and wait for administrator approval.

3. Forward `127.0.0.1:18081` on `edge` to `app:8081`:

   ```sh
   latchet forward add 18081 app:8081 --json
   ```

4. Turn on `proxy_protocol on;` in the `nginx` `stream` `server` block on
   `edge`, then test and reload `nginx`:

   ```nginx
   stream {
       limit_conn_zone $binary_remote_addr zone=per_ip:10m;

       server {
           listen 8444;
           limit_conn per_ip 20;
           proxy_connect_timeout 5s;
           proxy_timeout 60s;
           proxy_protocol on;
           proxy_pass 127.0.0.1:18081;
       }
   }
   ```

   ```sh
   nginx -t && nginx -s reload
   ```

5. Configure the private backend on `app` to parse PROXY protocol and trust
   only `127.0.0.1` (for example, `nginx` HTTP behind `latchet expose`):

   ```nginx
   http {
       server {
           listen 127.0.0.1:8081 proxy_protocol;
           set_real_ip_from 127.0.0.1;
           real_ip_header proxy_protocol;
           location / {
               return 200 "client=$remote_addr\n";
           }
       }
   }
   ```

6. Open TCP `8444` in `edge`'s firewall and verify from an external host:

   ```sh
   ufw allow 8444/tcp
   curl -fsS http://<edge-public-ip>:8444/
   ```

Keep the Latchet policy rule restricted to `node:edge` when the backend trusts
PROXY headers so no other node can connect directly and forge a source IP.

Do **not** combine `nginx` `proxy_protocol on;` with `latchet expose add --proxy-protocol`:
`latchet expose add --proxy-protocol` prepends a second header for in-network node
identity (see [Recipe: pass Latchet identity to an HTTP proxy](recipe-proxy-protocol.md)), which
causes standard backends to reject the connection.

UDP does not support PROXY protocol. A private UDP service behind `nginx`
`stream` and `latchet forward add --udp` always sees `127.0.0.1` as its peer
address, not the external client's IP.

## Firewall and rate limiting

Configure host firewall rules and connection limits on `edge` before opening
public ports:

- Open only the exact TCP or UDP ports each service needs (for example `ufw allow 8443/tcp` or `ufw allow 27015/udp`).
- Keep `limit_conn` on every public TCP `stream` server block.
- Apply host firewall rate limits (`nftables` or `iptables`) on public UDP ports.

## Self-hosted

On a self-hosted server, the administrator exports, checks, proposes and applies policy changes on the
administration machine (see [Operate a Latchet server](<DOCS_URL>/operator/server.md)):

```sh
latchet-server --data /var/lib/latchet --json admin policy show |
  jq '.document' > latchet-policy.json
# Edit latchet-policy.json to add the rule and tests, then:
latchet-server --data /var/lib/latchet admin policy check latchet-policy.json
latchet-server --data /var/lib/latchet admin policy propose latchet-policy.json
latchet-server --data /var/lib/latchet admin policy apply <proposal-id> --yes-i-reviewed <proposal-id>
```
