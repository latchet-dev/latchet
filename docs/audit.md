# Verify an approval log

On the hosted service at <https://app.latchet.dev>, export the audit log as JSONL
or CSV from the **Audit log** page or the REST API. This page is for a
self-hosted `latchet-server`.

`latchet audit verify` checks a self-hosted approval log export offline. It does
not contact the server. The log records policy applies, node tag changes,
cross-organization approvals and revocations, and the admissions and removals of
persistent child nodes. It holds each document's digest, not the document or any
traffic.

An export that holds an entry for a persistent child node needs a
`latchet audit verify` as new as the server that wrote it. Older versions reject
the whole export.

## Check one export

Ask the operator for an export directory
(`latchet-server --data /var/lib/latchet admin audit export --out export`) and the log public key
(`latchet-server --data /var/lib/latchet admin audit key`). Get the key over a trusted channel and set
`LOG_KEY` to its 64 hexadecimal characters.

```sh
latchet audit verify export --log-key "$LOG_KEY"
```

The verifier checks the entries, the signature on `checkpoint.txt`, and that the
checkpoint matches the entries. On success it prints the origin, entry count and
root hash. Add `--json` for structured output.

## Check that the log only grew

Save `checkpoint.txt` from each verified export. At the next review, put the new
export in `new-export/` and compare it with the saved checkpoint, here named
`previous-checkpoint.txt`:

```sh
latchet audit verify new-export --log-key "$LOG_KEY" --previous previous-checkpoint.txt
```

The verifier confirms that the new export contains every record from the earlier
one. Keep the key and the checkpoint where the server cannot change them.

## What failure means

| Result | What to do |
|---|---|
| `audit_log_invalid` | Confirm the export directory and the public key. Reject the export if both are correct. |
| `audit_inconsistent` | Use a checkpoint from the same log and network. If it still fails, investigate a rewrite or replacement of the log. |
| `not_found` | Ask the operator for a complete export. |

A verified log proves what was recorded. It cannot show that an apply is missing.
To find one, compare the recorded policy versions and digests with the approved
policies you kept separately.

A new log key starts a new log. A checkpoint from the old log cannot prove
continuity for the new one. An operator starts one when
[the log is full](operator/server.md#when-the-approval-log-is-full).

See the [approval log specification](spec/approvals.md) for the format and limits.
