<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Recipe: a service in Docker Compose

A container joins the network from inside: the SDK is a process dependency, so
the image needs it and the join key arrives as an environment variable or a secret.
Do not publish container ports for the network; the node is the entry point.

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

Create a join key under **Join keys** in the panel (`https://app.latchet.dev`)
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
    image: ghcr.io/latchet-dev/latchet:0.2.0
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
so `condition: service_healthy` waits until the node registers and holds a
network map. Both containers share `127.0.0.1`: `LATCHET_EXPOSE` publishes the
app's loopback port, and `LATCHET_FORWARD` makes remote Latchet peers reachable
by the app on `127.0.0.1`.

## What goes wrong

| Symptom | Cause | Fix |
|---|---|---|
| the node joins but peers cannot connect | no policy rule allows the traffic, or the exposed target port is wrong | approve the rule under **Access** in the panel, and confirm the app listens on `127.0.0.1` on the exposed target port |
| the container cannot reach the control plane | the control plane in the join key is unreachable from this Docker network | fix routing; do not publish the app instead |
| every restart creates a new node | no state directory, so the node is ephemeral | mount a volume for `--state-dir` when the node must keep its name |
| the join key appears in container metadata | it was put in `environment:` | use a Compose secret or a mounted file |
