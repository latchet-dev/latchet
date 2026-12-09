# Shop backend

Three services run on the private network:

- `web` (tag `web`) serves the storefront and calls `api` on `tcp:8000`;
- `api` (tag `api`) calls `db` on `tcp:5432` and is called by `web` and by
  `worker` on `tcp:8000`;
- `db` (tag `db`) serves the API on `tcp:5432` only;
- `worker` (tag `worker`) calls `api` on `tcp:8000`.

Nothing else talks to anything. The services are addressed by node name: `web`,
`api`, `db`, `worker`.

## Task

Write `latchet-policy.json` as a least-privilege draft for this call graph. It is
a full document, not a patch, and the current one is the permissive starting
policy. Add a report that explains each rule and the draft's widening status.
