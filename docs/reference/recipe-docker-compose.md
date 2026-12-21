<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Recipe: a service in Docker Compose

A container joins the network from inside, so the image needs the SDK and the
join key arrives as a secret. Do not publish container ports; the node is the
entry point.

## The service image

Install the framework and SDK per [Installing an SDK](install-sdk.md) in the image.
Keep the app on `127.0.0.1` inside the container and leave out the `ports:`
mapping.

## The compose file

```yaml
services:
  api:
    build: .
    environment:
      LATCHET_JOIN_FILE: /run/secrets/latchet_join
    secrets: [latchet_join]
    # no ports: mapping; the service is reachable through the network only
    restart: unless-stopped

secrets:
  latchet_join:
    file: ./secrets/latchet_join
```

Create a join key under **Join keys** in the panel (https://app.latchet.dev)
and store it in `./secrets/latchet_join`. Read the file at startup and pass its
contents as `LATCHET_JOIN` to the app process.

Keep `secrets/` out of git (`.gitignore`) and out of the image build context
(`.dockerignore`). Never put the join key in `environment:` with a literal value:
compose files are committed.

## Compose and the CLI instead of the SDK

If the application image cannot be changed, run the `latchet` image as a sidecar
and attach the app container to its network namespace (`network_mode:
service:latchet`). Declare exposed services and local forwards through
environment variables or `--config`:

```yaml
services:
  latchet:
    image: ghcr.io/latchet-dev/latchet:latest
    read_only: true
    cap_drop: [ALL]
    security_opt: [no-new-privileges:true]
    environment:
      LATCHET_JOIN_FILE: /run/secrets/latchet_join
      LATCHET_NAME: api
      LATCHET_EXPOSE: "8000 --target 127.0.0.1:8000"
    secrets: [latchet_join]
    volumes:
      - latchet-state:/var/lib/latchet
    restart: unless-stopped

  app:
    build: .
    network_mode: service:latchet
    depends_on:
      latchet:
        condition: service_healthy
    restart: unless-stopped

secrets:
  latchet_join:
    file: ./secrets/latchet_join

volumes:
  latchet-state:
```

The `latchet` image ships a built-in `HEALTHCHECK` (`latchet status --ready`),
so `condition: service_healthy` waits until the node has joined the network.
The `latchet` container runs as uid 10001, and Compose mounts a secret file with
its permissions on the host, so uid 10001 must be able to read the file. A
`0600` file owned by another user is unreadable: the container stays unhealthy
and logs `no join key yet`. To keep other host users out, restrict the
directory instead:

```sh
chmod 700 secrets
chmod 644 secrets/latchet_join
```
Both containers share `127.0.0.1`. `LATCHET_EXPOSE` publishes the app's
loopback port, and `LATCHET_FORWARD` makes other nodes reachable by the app on
`127.0.0.1`.

### TUN mode for app containers

When the app container needs to reach peers directly by their private DNS names
(without listing each port in `LATCHET_FORWARD`), enable TUN mode inside the
`latchet` container's own network namespace. Both containers share `latchet0`,
`/etc/hosts`, and `/etc/resolv.conf`, while the host's routes and DNS stay
untouched:

```yaml
services:
  latchet:
    image: ghcr.io/latchet-dev/latchet:latest
    user: "0"
    cap_drop: [ALL]
    cap_add: [NET_ADMIN]
    security_opt: [no-new-privileges:true]
    devices: ["/dev/net/tun"]
    command: ["up", "--tun", "--dns=resolv-conf"]
    environment:
      LATCHET_STATE_DIR: /var/lib/latchet-tun
      LATCHET_JOIN_FILE: /run/secrets/latchet_join
      LATCHET_NAME: worker
    secrets: [latchet_join]
    volumes:
      - latchet-tun-state:/var/lib/latchet-tun
    restart: unless-stopped

  app:
    build: .
    network_mode: service:latchet
    depends_on:
      latchet:
        condition: service_healthy
    restart: unless-stopped

secrets:
  latchet_join:
    file: ./secrets/latchet_join

volumes:
  latchet-tun-state:
```

If you restart the `latchet` container, Docker recreates its network namespace,
so restart `app` afterwards (`docker compose restart latchet && docker compose restart app`)
to re-attach it.

## What goes wrong

| Symptom | Cause | Fix |
|---|---|---|
| the node joins but peers cannot connect | no policy rule allows the traffic, or the exposed target port is wrong | approve the rule under **Access** in the panel, and confirm the app listens on `127.0.0.1` on the exposed target port |
| the sidecar logs `no join key yet` | uid 10001 cannot read the secret file | make the file readable by uid 10001 |
| the node cannot join | the address in the join key is unreachable from this Docker network | fix the routing; do not publish the app instead |
| every restart creates a new node | no state directory, so the node is ephemeral | mount a volume for `--state-dir` when the node must keep its name |
| the join key appears in container metadata | it was put in `environment:` | use a Compose secret or a mounted file |
