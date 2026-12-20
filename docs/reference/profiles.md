<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
<!-- Generated from service profiles. -->
# Service profiles

A service profile is a starting point for the policy draft of a well-known service. It names the ports the service listens on and what each one is for, the ports that must not be published and why, and a policy fragment with one test per port. The fragment is a draft: a human still proposes it, reviews the reachability difference and applies it.

In the Latchet Agent Skill, the profile tool replaces the placeholders {client} and {server} with the selectors you pass. Paths like `scripts/profile` are inside the Latchet Agent Skill folder (`agent-kit/skills/latchet/`).

## Use a profile

1. `scripts/detect-project` may report `suggested_profiles` for a project it recognises; the name in that output is the profile name.
2. Render the fragment with the two selectors that name the client and the server in the network:

   ```sh
   scripts/profile render <profile> --client node:<client> --server node:<server>
   ```

   Selectors must be `node:<name>` or `tag:<tag>`; wildcards are refused.
3. A fragment is already a complete `latchet-policy.json` for that one service, with `endpoints` empty. To merge several services into one draft, concatenate their `rules` and their `tests` and keep one `endpoints` list; add `routes` only when the deployment has a router. Keep every deny test.
4. Submit the draft as a proposal on the hosted service (`https://app.latchet.dev`, see [Add Latchet to a project](workflow.md#5-hand-the-draft-to-the-human)) or hand `latchet-policy.json` to the human to review and approve in the panel's **Access** tab. On a self-hosted server, see the [Self-hosted](policy-guide.md#self-hosted) section of the policy guide to check and propose the draft with `latchet-server`.

## Profiles

| Service | Profile | Ports it publishes | Ports that must not be published |
| --- | --- | --- | --- |
| ComfyUI | `comfyui` | 8188 | 6006, 8888 |
| Gitea | `gitea` | 3000 | 22 |
| Grafana | `grafana` | 3000 | 22 |
| Jupyter | `jupyter` | 8888 | 22 |
| MinIO | `minio` | 9000 | 9001 |
| Ollama | `ollama` | 11434 | 3000, 8888 |
| Open WebUI | `open-webui` | 8080 | 5432, 6379, 11434 |
| PostgreSQL | `postgresql` | 5432 | 6432, 9187 |
| Qdrant | `qdrant` | 6333, 6334 | 22 |
| Redis | `redis` | 6379 | 9121, 16379, 26379 |

## ComfyUI

Node-graph UI and API for image generation.

**Ports it listens on**

| Port | Protocol | Purpose |
| --- | --- | --- |
| 8188 | tcp | The web UI, the HTTP API that queues and retrieves generations, and the websocket that streams progress. |

**Ports that must not be published**

| Port | Protocol | Why |
| --- | --- | --- |
| 8888 | tcp | Jupyter and other notebook servers shipped in AI images are a shell on the host; they are not part of the generation API. |
| 6006 | tcp | TensorBoard and similar training dashboards expose model internals and logs, not the generation API. |

**Policy fragment**, rendered with `scripts/profile render comfyui --client node:app --server node:comfyui`:

```json
{
  "rules": [
    {
      "src": [
        "node:app"
      ],
      "dst": [
        "node:comfyui"
      ],
      "ports": [
        "tcp:8188"
      ]
    }
  ],
  "tests": [
    {
      "src": "node:app",
      "dst": "node:comfyui",
      "port": "tcp:8188",
      "expect": "allow"
    },
    {
      "src": "node:app",
      "dst": "node:comfyui",
      "port": "tcp:8888",
      "expect": "deny"
    },
    {
      "src": "node:app",
      "dst": "node:comfyui",
      "port": "tcp:6006",
      "expect": "deny"
    }
  ],
  "endpoints": []
}
```

- The API has no authentication of its own and the generation queue is shared: every allowed peer can read prompts, download models and consume the GPU.
- Prompts and generated images are sensitive; keep the allowed source list to the nodes that must generate.

## Gitea

Self-hosted Git service with an HTTP web UI and API, plus an optional SSH server.

**Ports it listens on**

| Port | Protocol | Purpose |
| --- | --- | --- |
| 3000 | tcp | The HTTP web UI and API, including git over HTTP. |

**Ports that must not be published**

| Port | Protocol | Why |
| --- | --- | --- |
| 22 | tcp | The SSH side of Gitea is a second authentication surface with its own keys. Publish HTTP on 3000 by default; if SSH is needed, put it on its own tagged node and ask the administrator to approve that tag separately. |

**Policy fragment:** generate with `scripts/profile render gitea --client node:app --server node:gitea`.

- HTTP and SSH are two different authentication surfaces: give them different tags and different policy entries so a client using the API does not automatically get push over SSH.
- The HTTP port serves both read and write: allow it only to clients that may push.

## Grafana

Dashboard and alerting UI that reads from data sources.

**Ports it listens on**

| Port | Protocol | Purpose |
| --- | --- | --- |
| 3000 | tcp | The web UI, API and alerting endpoints. |

**Ports that must not be published**

| Port | Protocol | Why |
| --- | --- | --- |
| 22 | tcp | A host shell next to the dashboard can read its data-source credentials; keep SSH on the host. |

**Policy fragment:** generate with `scripts/profile render grafana --client node:app --server node:grafana`.

- The UI and the admin API share port 3000: a peer allowed there can change dashboards, data sources and users depending on its Grafana role. Create per-client users with viewer roles.
- Disable anonymous access before publishing the port.

## Jupyter

Notebook server that exposes an interactive Python kernel over HTTP and WebSocket.

**Ports it listens on**

| Port | Protocol | Purpose |
| --- | --- | --- |
| 8888 | tcp | The notebook and kernel WebSocket: browsers, notebook clients and automation all connect here. |

**Ports that must not be published**

| Port | Protocol | Why |
| --- | --- | --- |
| 22 | tcp | A host shell next to a notebook is root-equivalent. Publish only the notebook port; keep SSH on the host. |

**Policy fragment:** generate with `scripts/profile render jupyter --client node:app --server node:jupyter`.

- The notebook token in the URL is a password, not per-client authorization: every peer allowed on 8888 can open any notebook and run code in every kernel it owns. Create one Jupyter user, or one server, per client you allow.
- Kernel and terminal ports are loopback-only by default; do not publish them.

## MinIO

S3-compatible object store with an API port and a separate web console.

**Ports it listens on**

| Port | Protocol | Purpose |
| --- | --- | --- |
| 9000 | tcp | The S3 API used by clients, SDKs, backup tools and applications. |

**Ports that must not be published**

| Port | Protocol | Why |
| --- | --- | --- |
| 9001 | tcp | The web console logs in with the root or console credentials and can change buckets, users and policies. Keep it on the object-store host and reach it through the host, not the network. |

**Policy fragment:** generate with `scripts/profile render minio --client node:app --server node:minio`.

- The S3 API uses access keys and per-bucket policies; create one key per allowed client instead of sharing the root credentials.
- Publishing the console would let a network peer try root credentials against the whole object store.

## Ollama

Serves local language models over an HTTP API.

**Ports it listens on**

| Port | Protocol | Purpose |
| --- | --- | --- |
| 11434 | tcp | The model API: generate, chat, embed, list and pull models, and report the server version. |

**Ports that must not be published**

| Port | Protocol | Why |
| --- | --- | --- |
| 3000 | tcp | A chat web UI (Open WebUI and similar) is a separate service for separate people; run it as its own node with its own profile instead of publishing it from the model server. |
| 8888 | tcp | Notebook and Jupyter servers bundled with model images are a shell on the host, not part of the model API. |

**Policy fragment:** generate with `scripts/profile render ollama --client node:app --server node:ollama`.

- The API has no authentication of its own, so the network policy is the only access control. Allow only the nodes that need inference.
- A peer allowed on 11434 can list, pull and delete models and read every prompt, so keep the rule narrow and keep a deny test for the ports above.

## Open WebUI

Self-hosted chat UI and OpenAI-compatible API in front of one or more model servers.

**Ports it listens on**

| Port | Protocol | Purpose |
| --- | --- | --- |
| 8080 | tcp | The web UI and its HTTP API, including the OpenAI-compatible endpoint and the websocket that streams replies. |

**Ports that must not be published**

| Port | Protocol | Why |
| --- | --- | --- |
| 5432 | tcp | Its PostgreSQL database when one is configured. Database access belongs to the database's own profile and node; publishing it from the UI node turns one approval into two services. |
| 6379 | tcp | The Redis instance used for sessions and websocket fan-out. It holds live session data and has no separate access control of its own. |
| 11434 | tcp | The model server it calls. Publish that port from the model server's node with the Ollama profile, so the model API has its own rule and its own deny tests. |

**Policy fragment:** generate with `scripts/profile render open-webui --client node:app --server node:open-webui`.

- The first account that signs in becomes the administrator, so publishing this port exposes an admin surface; allow only the people and nodes that need the UI.
- The model server and the database are reached by the UI node over the network; give each of them its own node and its own profile instead of publishing their ports here.

## PostgreSQL

Relational database that speaks the PostgreSQL wire protocol.

**Ports it listens on**

| Port | Protocol | Purpose |
| --- | --- | --- |
| 5432 | tcp | The SQL protocol: applications, drivers, migration tools and replication clients all connect here. |

**Ports that must not be published**

| Port | Protocol | Why |
| --- | --- | --- |
| 9187 | tcp | The metrics exporter (postgres_exporter and similar) is unauthenticated and names databases, tables and query shapes; keep it on the database host. |
| 6432 | tcp | The PgBouncer admin console can pause, resume and reconfigure the pooler; it must stay on the database host. |

**Policy fragment:** generate with `scripts/profile render postgresql --client node:app --server node:postgresql`.

- Connections carry database credentials and row data. The network is encrypted, but authorization is the policy: allow only the nodes that run the application.
- Use the database from a client with forward or the SDK's dial, so the database port is bound to loopback on the database host and published only to the network.

## Qdrant

Vector database with a REST API and a gRPC API.

**Ports it listens on**

| Port | Protocol | Purpose |
| --- | --- | --- |
| 6333 | tcp | REST and dashboard API. |
| 6334 | tcp | gRPC API for high-throughput clients. |

**Ports that must not be published**

| Port | Protocol | Why |
| --- | --- | --- |
| 22 | tcp | A host shell next to the database is root-equivalent; keep SSH on the database host. |

**Policy fragment:** generate with `scripts/profile render qdrant --client node:app --server node:qdrant`.

- REST on 6333 and gRPC on 6334 are two entry points to the same data; if a client only needs one, allow only that port.
- Qdrant API keys are optional; without one every allowed peer has full access to the collections.

## Redis

In-memory data store that speaks RESP.

**Ports it listens on**

| Port | Protocol | Purpose |
| --- | --- | --- |
| 6379 | tcp | The RESP protocol: the whole data store, including administrative commands such as CONFIG, ACL and FLUSHALL. |

**Ports that must not be published**

| Port | Protocol | Why |
| --- | --- | --- |
| 26379 | tcp | Sentinel announces primaries and replicas and votes on failover; publishing it lets a peer see and influence how the deployment fails over. |
| 16379 | tcp | The cluster bus carries membership and slot gossip; it must stay between cluster nodes. |
| 9121 | tcp | The metrics exporter is unauthenticated and reveals keys, memory use and command rates. |

**Policy fragment:** generate with `scripts/profile render redis --client node:app --server node:redis`.

- There is no per-key authorization in the network layer: a peer allowed on 6379 gets the whole database, including FLUSHALL and CONFIG SET. Use Redis ACLs and a dedicated user for each allowed client.
- Keep Sentinel, the cluster bus and the metrics exporter off the published port list.

