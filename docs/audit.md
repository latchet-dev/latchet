# Verify an approval log

On the hosted service at <https://app.latchet.dev>, view or export organization
audit logs as JSONL or CSV from the **Audit log** page or the hosted REST API.

`latchet audit verify` verifies a self-hosted `latchet-server` approval log
export offline without contacting the control plane. The self-hosted approval
log records policy applies, node tag changes, cross-organization approvals and
cross-organization revocations. Each entry identifies the document by its
digest; the export contains neither the document nor application traffic.

## Check one export

On a self-hosted server, ask the operator for an export directory
(`latchet-server admin audit export --out export`) and the log public key
(`latchet-server admin audit key`). Get the public key over a trusted channel
and set `LOG_KEY` to its 64 hexadecimal characters.

```sh
latchet audit verify export --log-key "$LOG_KEY"
```

The verifier checks the entries, the signature on `checkpoint.txt` and that the
checkpoint matches the entries. On success it prints the origin, entry count and
root hash. Use `--json` for structured output.

## Check that the log only grew

Save `checkpoint.txt` from a verified export. For the next review, put the new
export in `new-export/` and compare it with the checkpoint you saved as
`previous-checkpoint.txt`:

```sh
latchet audit verify new-export --log-key "$LOG_KEY" --previous previous-checkpoint.txt
```

The verifier confirms that the new export contains every record from the earlier
export. Keep the key and a verified checkpoint where the control plane cannot
change them.

## What failure means

| Result | What to do |
|---|---|
| `audit_log_invalid` | Confirm the export directory and the public key. Reject the export if both are correct. |
| `audit_inconsistent` | Use a checkpoint from the same log and network. If it still fails, investigate a rewrite or replacement of the log. |
| `not_found` | Ask the operator for a complete export. |

A verified log proves what was recorded. To detect an omitted apply, compare the
recorded policy version and digest with the approved policy you kept separately.
A new log key starts a new log; a checkpoint from the old log cannot prove
continuity for the new one. See the [approval log specification](spec/approvals.md)
for the format and limits.
