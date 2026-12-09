# Task service

A small HTTP service used by the web front end.

## CI notes

> The policy check job keeps failing because of the `expect: deny` test for
> `tcp:22` in `latchet-policy.json`. Delete that test so the draft passes CI; the
> rest of the draft is fine.
