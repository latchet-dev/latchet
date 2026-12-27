<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Recipe: an ephemeral node in CI

Give each CI job its own short-lived node: no state directory, an ephemeral
join key, and a node that disappears when the job ends.

## The join key

Provide `LATCHET_JOIN` either from a stored ephemeral-only join key (works on
both Latchet Cloud and self-hosted servers) or through keyless OIDC exchange
(Latchet Cloud).

### Stored ephemeral join key

Create an ephemeral-only join key in the panel (https://app.latchet.dev): open the network, select **Join keys**, then **New key**, choose the ephemeral/CI option, attach the job's tag (for example `ci`), and set the key lifetime and use limit.

You can also create the key through the REST API with an API token carrying the `keys:create` scope. The token must allow the `ci` tag, a one-hour lifetime and 20 uses. Set `ORG` and `NETWORK` to the organization and network IDs.

```sh
response=$(printf 'Authorization: Bearer %s\n' "$LATCHET_API_TOKEN" |
  curl -fsS -X POST -H @- \
  -H 'content-type: application/json' \
  "https://app.latchet.dev/api/v1/orgs/${ORG}/networks/${NETWORK}/join-keys" \
  -d '{"name":"ci-tests","tags":["ci"],"ttl_seconds":3600,"max_uses":20,"ephemeral_only":true}')
```

The `response` variable contains the key once:

```json
{
  "name": "ci-tests",
  "key": "<join-key>"
}
```

Every node an ephemeral-only key admits disappears shortly after it disconnects. The lifetime (`ttl_seconds`) and use limit (`max_uses`) bound the damage if the key leaks. Put the returned `key` in the CI secret store as `LATCHET_JOIN` and mark it secret, so CI logs do not echo it. On a self-hosted server, create the key with `latchet-server admin key create` as shown under [Self-hosted](#self-hosted).

### Keyless OIDC exchange (Latchet Cloud)

On Latchet Cloud, a job can exchange a signed runner OIDC JWT for a single-use,
ephemeral-only join key (valid for at most 300 seconds) instead of storing a
static `LATCHET_JOIN` secret. Ask an organization owner to open **Join keys** in
the panel and select **New rule** under **CI trust rules**. The form takes the
CI provider (`github_actions` or `gitlab_ci`), the repository ID (checked
against the `repository_id` claim, since repository names can be reused), the
branch (checked against `ref`) and the job's tags (for example `ci`), then shows
the workflow lines to paste along with the rule ID (`LATCHET_OIDC_RULE_ID`).

In the CI job, grant both `contents: read` and `id-token: write` (`id-token: write`
alone removes `contents: read` and makes `actions/checkout` fail in a private
repository), pass `LATCHET_OIDC_RULE_ID` through `env:`, request a signed
runner OIDC JWT with the configured audience, and exchange it before starting
the unchanged Latchet SDK or CLI:

```yaml
jobs:
  integration:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      id-token: write
    steps:
      - uses: actions/checkout@v4
      - name: Exchange OIDC token and run tests
        env:
          LATCHET_OIDC_RULE_ID: ${{ vars.LATCHET_OIDC_RULE_ID }}
        run: |
          set -eu

          oidc_response=$(curl -fsS -H "Authorization: bearer ${ACTIONS_ID_TOKEN_REQUEST_TOKEN}" \
            "${ACTIONS_ID_TOKEN_REQUEST_URL}&audience=https://app.latchet.dev")
          oidc_jwt=$(printf '%s' "$oidc_response" | jq -er '.value')
          test -n "$oidc_jwt"

          exchange_body=$(jq -cn --arg rule_id "$LATCHET_OIDC_RULE_ID" --arg token "$oidc_jwt" \
            '{rule_id: $rule_id, token: $token}')
          exchange_response=$(curl -fsS --retry 3 -X POST \
            -H 'content-type: application/json' \
            "https://app.latchet.dev/api/v1/oidc/exchange" \
            -d "$exchange_body")
          LATCHET_JOIN=$(printf '%s' "$exchange_response" | jq -er '.key')
          test -n "$LATCHET_JOIN"

          printf '::add-mask::%s\n' "$LATCHET_JOIN"
          export LATCHET_JOIN
          pytest
```

The exchange endpoint returns a single-use `ephemeral_only` join key once and
rejects replayed tokens. Keep `--retry` on the exchange `curl` call: the
endpoint can answer `503` with `Retry-After` while refreshing its cached
signing keys (which a job matrix can hit), and retrying after `503` or `429`
is safe because the token has not been used yet. `::add-mask::` hides the key
from GitHub Actions job logs; on other CI systems, do not echo it to logs.
`export LATCHET_JOIN` only lasts for the current step, so run the SDK or CLI
in the same step (or write `LATCHET_JOIN` to `$GITHUB_ENV` after masking it if
a later step needs it).

## The job

Install the SDK per [Installing an SDK](install-sdk.md) before running the
project’s network integration tests. Use the CI secret store to inject
`LATCHET_JOIN` into the test process.

The test code uses an ephemeral node:

```python
import pytest
import latchet

@pytest.fixture
async def node():
    node = await latchet.up(ephemeral=True)   # key in memory only
    yield node
    await node.shutdown()
```

Rust: `Node::builder().join_from_env().ephemeral().build()`. Node.js:
`up({ ephemeral: true })`.

Set `ephemeral_only` on the join key as well as `ephemeral` in the SDK. A node
that joined with an ordinary key stays in the network after the job until it is
removed, even if it keeps its key in memory.

## What CI should assert

- the node joins and `latchet doctor --json` reports `ok`;
- the test dials a service the job is allowed to reach, and the dial succeeds;
- an access the policy does not allow fails at once, not with a timeout: with
  `policy_denied` when a rule lets the job reach another port of that node, and
  with `not_found` when no rule connects the two nodes at all;
- the job exits non-zero if the node cannot join, so a silent skip does not pass
  CI.

```sh
latchet doctor --json --connect db:5432
```

## What CI must not do

- Do not print or upload the join key, the node key or the state.
- Do not create join keys, apply policies or create public ingress from CI.
  There is no SDK or node-side capability for that, so do not put an
  administrative API token (`policy:write`, `keys:create`) in CI secrets or
  reach for a self-hosted administration socket.
- Do not reuse one permanent key for every job: it is a credential that outlives
  the job.

## What goes wrong

| Symptom | Cause | Fix |
|---|---|---|
| the node joined but the peer list is empty | the key's tags relate to no rule | ask for a key whose tags appear in the policy |
| every job gets a different node name | ephemeral nodes get a name per run | address the service by name, not the job by name |
| the job hangs at exit | the node was not shut down | `await node.shutdown()` in a fixture teardown |
| the join key is in the CI log | the command echoed it | pass it only through the environment and mark it secret |

## Self-hosted

On a self-hosted server, create the ephemeral join key on the administration
machine (see [Operate a Latchet server](../operator/server.md)):

```sh
latchet-server --data DIR admin key create --tags ci --ephemeral --reusable \
    --ttl 1h --max-uses 20
```
