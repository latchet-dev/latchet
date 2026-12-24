# Contributing

Latchet is developed in this repository: the SDKs, the CLI, the protocol, the
control server and relay, the network lab, the documentation and the agent kit.
`latchet-go`, `latchet-docs` and `latchet-skills` are mirrors generated from it,
so send issues and pull requests here.

Read [AGENTS.md](AGENTS.md) first. It has the rules a change must follow, for
people and agents alike.

## Before you open a pull request

1. Enable the tracked Git hooks right after cloning:

   ```sh
   make install-hooks
   ```

   This sets `git config core.hooksPath .githooks`. The hooks enforce:

   - `pre-commit`: `cargo fmt --all -- --check`, `make licenses`, `make versions`, and staged secret scanning with `gitleaks`.
   - `commit-msg`: the `Signed-off-by` DCO trailer.
   - `pre-push`: GitHub noreply author and committer emails, commit signatures, and `make lint-public`.

2. Keep each pull request to one change, and say why it is needed.
3. Run `make check` from the repository root and fix what it reports. It needs
   the tools listed in [AGENTS.md](AGENTS.md#build-and-check); without them,
   run it in the check image:

   ```sh
   docker build -t latchet-check -f scripts/check.Dockerfile scripts
   docker run --rm -v "$PWD:/src" -w /src latchet-check make check
   ```

4. If the change touches the control channel, the relay or the data path, run
   the container lab too (`lab/build-image.sh`, then `lab/run-all.sh`, then
   `lab/down.sh`) and add a scenario under `lab/scenarios/` for a bug fix.
5. List in the pull request the checks you ran and the ones you could not run.

The CI runs the same `make check`, the binding tests and the Windows and macOS
integration tests on every pull request.

## Changes to saved files

From version 0.2.0, a change to the format of `state.json`, `node-config.json`
or `published.json` must migrate existing files in place. A node that already
joined a network must not have to join again after an upgrade.

## Sign off and sign your commits

Every commit needs a `Signed-off-by` line. It certifies that you wrote the
change, or otherwise have the right to submit it, under the license of the
directory it touches, as described in the
[Developer Certificate of Origin](https://developercertificate.org/).
`git commit -s` adds the line.

Every commit must also carry a verified signature (GPG, SSH or S/MIME). To sign
with an SSH key you already use for GitHub:

```sh
git config gpg.format ssh
git config user.signingkey ~/.ssh/id_ed25519.pub
git config commit.gpgsign true
```

Then add the same key to your GitHub account as a signing key. A pull request
with an unsigned or unverified commit is not merged; rewrite the branch with
`git rebase --exec 'git commit --amend --no-edit -s -S' main` and push it again.

## Licenses

The control server and relay (`crates/latchet-server/`, `crates/latchet-relay/`)
are AGPL-3.0-only; everything else is Apache-2.0. A contribution is made under
the license of the directory it changes. Apache-2.0 code must not depend on the
AGPL-3.0 crates; `make check` enforces it.

The server and relay take bug reports and feature requests as issues, but do
not merge outside pull requests yet. If you have a fix for them, describe it in
an issue and a maintainer will make the change.

## Security reports

Do not report security issues in public issues or pull requests. Follow
[SECURITY.md](SECURITY.md) instead.
