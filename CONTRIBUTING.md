# Contributing

Contributions to Latchet are welcome across the `latchet-dev` repositories
(`latchet`, `latchet-server`, `latchet-go`, `latchet-docs`, and
`latchet-skills`).

## Before you open a pull request

1. Keep each pull request focused on one change.
2. Run `make check` from the repository root and fix any formatting, lint,
   license, build, or test failures before pushing.
3. Keep code comments focused on *why* a choice was made rather than restating
   the implementation. Public documentation and CLI messages must stay direct,
   accurate, and free of secrets.
4. Do not introduce GPL, AGPL, or LGPL dependencies into the Apache-2.0 crates
   (`latchet`, `latchet-core`, `latchet-proto`, `latchet-ffi`, `latchet-cli`,
   `latchet-tun`, or language bindings).
5. In `latchet-server`, changes that affect control, relay, or data-path
   networking must also be verified with the container lab (`lab/run-all.sh`
   from a clean state, then `lab/down.sh`).

## Sign your commits (DCO)

Every commit in a pull request needs a `Signed-off-by` line. It states that you
wrote the change, or otherwise have the right to submit it, under the
repository's license, as described in the
[Developer Certificate of Origin](https://developercertificate.org/).
`git commit -s` adds the line for you.

## latchet-server

`latchet-server` (the control server and relay, AGPL-3.0) takes bug reports
and feature requests as issues, but does not merge outside pull requests yet.
If you have a fix, describe it in an issue and we will make the change.

## Security reports

Do not report security issues in public issues or pull requests. Follow
[SECURITY.md](SECURITY.md) instead.
