# AGENTS.md

Rules for anyone changing this repository, people and agents alike.
[README.md](README.md) explains the layout, [CONTRIBUTING.md](CONTRIBUTING.md)
how to send a change, [docs/spec/](docs/spec/README.md) the protocol and
[docs/threat-model.md](docs/threat-model.md) what the design defends against.

## Priorities

When goals conflict, decide in this order:

1. Security and the smallest attack surface.
2. Thinness: lines of code, dependencies, resident memory and CPU, binary size.
   The size of what an application gains by linking the SDK matters most.
3. Performance.
4. Number of features.

So leave out a feature, dependency, listening port or setting that is not
needed. Everything is denied by default: a port that no policy allows and no
node has published stays unreachable. A change that makes the default behavior
wider needs a maintainer's decision before any code is written; open an issue
first.

Never raise any `sdk_size_increments` entry in `scripts/size-budgets.json` on
your own. Raising an SDK size budget requires explicit reviewer approval and a
commit message line `SDK-BUDGET-APPROVED: <reason>`; CI enforces this via
`scripts/check-size-budgets.py --guard-base-ref`.

## Security rules

- Do not write cryptography. Do not implement or combine ciphers, key
  exchanges or key derivation. Sessions use QUIC and TLS 1.3 (`quinn`,
  `rustls`), the control channel and the TCP relay channel TLS 1.3
  (`tokio-rustls`), identities and signatures Ed25519, relay cookies
  HMAC-SHA256, all through `ring`; the post-quantum hybrid key exchange comes
  from its TLS provider. The one exception is the MCU gateway's device link
  ([docs/spec/mcu-gateway.md](docs/spec/mcu-gateway.md)), which uses ECDSA P-256
  through `rustls` and `ring` because microcontrollers support it; nothing else
  uses it. Random numbers come from the operating system. TLS peers are pinned
  to their expected public key: no WebPKI, no TLS 1.2 and no 0-RTT.
- Applying policy, creating ingress endpoints and join keys, and removing
  nodes exist only on the server's local admin socket. Do not add an
  equivalent to the SDKs, the node side of the CLI or the control channel.
- The relay and the control server never see plaintext. The relay keeps no
  per-client state before authentication and never answers with more bytes
  than it received.
- Every parser of network input has a length limit and a fuzz target (`fuzz/`
  for the Apache-2.0 crates, `crates/latchet-server/fuzz/` for the server).
  Every resource allocated per peer has a cap.
- Logs, error messages and test output never contain private keys, join keys
  or tickets.
- `latchet-proto`, `latchet-policy`, `latchet-audit`, `latchet-control`,
  `latchet-tun`, `latchet`, `latchet-server` and `latchet-relay` keep
  `#![forbid(unsafe_code)]`. Elsewhere every `unsafe` block has a `SAFETY:`
  comment that states why it is sound, and the pull request lists each new or
  changed block so it can be reviewed.
- Platform-specific code goes in a `sys` module (`crates/latchet-core/src/sys/`,
  `crates/latchet-cli/src/sys/`, `crates/latchet-ffi/src/sys/`) or in
  `latchet-sys`. Keep `cfg(unix)` and `cfg(windows)` out of the rest.

## Licenses and dependencies

- The license follows the directory. `crates/latchet-server/`,
  `crates/latchet-relay/` and `lab/evil-server/` are AGPL-3.0-only and every
  Rust file in them starts with `// SPDX-License-Identifier: AGPL-3.0-only`.
  Everything else is Apache-2.0.
- An Apache-2.0 crate never depends on an AGPL-3.0 crate, not even as a
  dev-dependency. Tests that need the server belong in `lab/` or next to the
  server. `scripts/check-licenses.py` enforces this in `make check`.
- Every crate's `Cargo.toml` states its license.
- Dependencies must pass `cargo deny check` ([deny.toml](deny.toml)). A new
  dependency needs a reason in the pull request: what it does, its license,
  and why the standard library or an existing dependency does not do. The
  dependency tree of `latchet-core` never contains an HTTP framework, a
  database or `openssl`.
- Do not copy code from other projects unless its license allows it and the
  pull request says where it came from. `third_party/quinn-proto` is the
  crates.io release plus the patches in `third_party/patches/`;
  `scripts/vendor-quinn-proto.sh --check` verifies that.

## Tests

- A feature is done when it works on a real path: a lab scenario, the CLI or
  an SDK. A library function with unit tests alone is not.
- Every bug fix comes with a test that fails without the fix. Network behavior
  is tested in `lab/scenarios/` with real nodes, relays and a control server;
  do not mock what they do.
- Fix the code when a test fails: keep its assertions as they are and do not
  mark it `#[ignore]`. Stubs and hard-coded values do not count as a feature.
- Measure performance only on release builds on Linux, and report the
  environment and a plain TCP baseline measured on the same machine.
- When you report results, list the checks you ran and the ones you did not.
  A failing test is reported as failing, a missed target with its measured
  value.

## Documentation and text

- Documents describe the current state. When something changes, rewrite or
  delete the old text; do not append dated updates or change logs. History
  lives in Git.
- Each fact lives in one place: names, domains and URLs in
  [NAMING.md](NAMING.md) and `crates/latchet-proto/src/naming.rs`, the
  protocol in `docs/spec/`. Link to it instead of copying it. Write the
  documentation URL as `<DOCS_URL>`.
- `docs/` and `agent-kit/` share their pages: edit the agent kit and run
  `python3 scripts/gen-docs.py`. Chinese pages under `docs/zh/` carry the
  hash of their English source and must be updated with it.
- A change that users notice adds one line under "Unreleased" in
  `docs/changelog.md` and `docs/zh/changelog.md`. Say what they can do now or
  what no longer goes wrong, not how it was built. A release renames that
  section to its version and date.
- Paths and commands in documents must exist and run. When you rename or
  delete a file, fix every reference.
- User-facing text is plain English, one idea per sentence. Error messages say
  what happened, then what to do; every error code has a hint. Every CLI
  command supports `--json` with a stable shape.
- Code comments are English and explain why, not what. No ticket numbers or
  dates in comments.
- `scripts/lint-public.sh` checks every tracked file for leaked secrets,
  internal names, marketing phrases and broken links.
- The product never calls a language model.

## Layout

- Scripts live in `scripts/` or `lab/` and start with a comment that says what
  they do and how to run them. Do not commit one-off scripts, backups,
  commented-out code or generated output (`target/`, wheels, npm packages,
  images, packet captures). A generated file that is committed must be
  reproducible by a script.
- Lab scripts only create, change and remove the containers and networks of
  the lab itself.
- Do not publish packages, images or releases yourself. The release workflow
  builds them, and maintainers approve each publishing step.

## Build and check

Toolchain: Rust 1.91.0 (pinned in `rust-toolchain.toml`) with `rustfmt` and
`clippy`. `make check` also needs `cargo-deny`, `cargo-xwin`, Node.js 22,
Python 3.11 or newer, `shellcheck` and `gitleaks`;
`scripts/check.Dockerfile` builds an image that has all of them.

| Command | What it does |
|---|---|
| `make all` | build every crate and run every test |
| `make check` | the gate a pull request must pass (see the `Makefile`) |
| `make fmt`, `make clippy`, `make test`, `make deny` | single steps |
| `make windows` | clippy and build for Windows x64 and ARM64 with `cargo-xwin` |
| `cargo test -p latchet-tun` | run the device-independent TUN packet stack tests |
| `make lint-public` | content lint, shellcheck and the secret scan |
| `make licenses` | the license split |
| `make site-browser` | build `target/site/` if missing, serve it locally and run `site/tests/browser-checks.mjs` (`PLAYWRIGHT_CORE`, `AXE_CORE`, `BROWSER_CHANNEL` and `SITE_BROWSER_PORT` override the browser tools and port) |
| `make mcu-device` | fetch mbedTLS 3.6.8 into `target/mcu-device/mbedtls` (unless `MBEDTLS_DIR` is set) and run the MCU device C client unit, E2E and sanitizer (`ASan`/`UBSan`) tests |
| `make script-self-tests` | run offline self-tests for `scripts/publish-r2.sh`, `scripts/gen-pkg-manifests.py`, `scripts/xwin.sh`, `scripts/ci-scope.sh` and `lab/lib/summarize.py` |
| `sh scripts/test-verify-release.sh` | run offline unit tests for `scripts/go-module-version.sh` and `scripts/verify-release.sh` |
| `python3 scripts/test-api-examples.py` | verify hosted API examples keep `LATCHET_API_TOKEN` out of CLI arguments |
| `python3 scripts/test-install-examples.py` | validate Compose YAML in install guides with `docker compose` and Node.js source installs with `npm` |
| `lab/build-image.sh`, `lab/up.sh`, `lab/down.sh` | build, start and remove the container lab |
| `lab/run-all.sh [filter]` | run on Linux with up to 8 slots, one group of CPU cores per slot. New scenarios start one at a time while host network queries are backed up. A filter matches a substring. Results go to `target/lab-work-1/lab.json` by default |
| `LAB_SLOT=20 lab/run-all.sh -j 8 [filter]` | reserve slots 20–27 for a full run. Sibling threads stay together. Dedicated measurements run alongside other scenarios. SDK memory uses up to seven slots. The first slot holds `target/lab-work-20/lab.json` and failure logs |
| `lab/affected.sh BASE [HEAD] \| xargs -r lab/run-all.sh --exact` | run the scenarios selected by the diff on Linux |
| `python3 lab/lib/parallel.py --update target/lab-work-20/lab.json` | update the duration table from successful runs |
| `bindings/python/build.sh`, `bindings/node/build.sh`, `bindings/go/build.sh`, `bindings/kotlin/build.sh --jvm`, `bindings/swift/build.sh` | build a language binding |
| `bindings/python/build.sh --check`, `npm --prefix bindings/node ci && bindings/node/build.sh --check` | check Rust formatting and clippy (and TypeScript types for Node.js) before building the binding |
| `bindings/kotlin/build.sh --jvm --debug && env -u ANDROID_HOME -u ANDROID_SDK_ROOT gradle --no-daemon --console=plain -p bindings/kotlin :jvm:test` | build the Kotlin/JVM JNI library and run its offline unit and JNI tests |
| `scripts/render-k8s-manifest.sh --check`, `helm lint --strict packaging/helm/latchet packaging/helm/latchet-operator`, `helm template ...` | verify `packaging/kubernetes/latchet.yaml` matches `packaging/helm/latchet`, lint both Helm charts strictly, and render default and conditional value branches (`scripts/render-k8s-manifest.sh` uses local `helm` or falls back to `alpine/helm:3.17.3` in Docker) |
| `bindings/swift/build.sh --debug && (cd bindings/swift && swift test -Xlinker -L$PWD/lib/<os>-<arch>)` | build the Swift native library and run its offline unit and FFI tests |

Run the checks that cover your change before you push, and say in the pull
request which checks you could not run (for example Windows, a TUN device or
an iOS simulator). On Windows the SDKs, the CLI, the daemon and TUN mode are
supported; the server and the relay are not.
