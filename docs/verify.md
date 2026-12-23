# Verify a release package

Check that a download is a genuine Latchet release before you install it.

## What you need

1. **The release files**: the `.tar.gz` or `.zip` archive, `SHA256SUMS`, and
   `SHA256SUMS.sig` from `https://get.latchet.dev`.
2. **The release signers**: save these two lines as a file named
   `allowed_signers`. They are the public keys of the two hardware keys that
   sign releases. A signature from either one is accepted.

```text
release@latchet.dev namespaces="latchet-release" sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIIdP+lZJ55K4bDkvR9MRfmr0QooNqyuVJqs027wbepfbAAAAE3NzaDpsYXRjaGV0LXJlbGVhc2U=
release@latchet.dev namespaces="latchet-release" sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIK3f6ZovNmjW93a8EudhEaou9r/pnFWNfrS4Nq46NhnJAAAAE3NzaDpsYXRjaGV0LXJlbGVhc2U=
```

3. **`ssh-keygen`** from OpenSSH 8.2 or newer. macOS and current Linux have it.
   Windows 10 ships OpenSSH 8.1, which is too old, but recent updates bring 9.5.
   Run `ssh -V` to see the version.

## Check the signature

```sh
ssh-keygen -Y verify -f allowed_signers -I release@latchet.dev -n latchet-release -s SHA256SUMS.sig < SHA256SUMS
```

A good signature prints `Good "latchet-release" signature for release@latchet.dev`.
Any other output means the files are not a Latchet release. Do not install them.

On Windows, run the command in `cmd.exe`. PowerShell does not support `<`.

## Check the archive integrity

```sh
sha256sum -c --ignore-missing SHA256SUMS          # Linux
shasum -a 256 -c --ignore-missing SHA256SUMS      # macOS
```

On Windows (PowerShell), compare the output of
`Get-FileHash <archive>.zip -Algorithm SHA256` with the matching line in
`SHA256SUMS`.

Each archive you downloaded must print `OK` or match its line in `SHA256SUMS`.
`--ignore-missing` skips the archives for platforms you did not download.

From the release after 0.2.5, `latchet-<version>.cdx.json` is published and
listed in `SHA256SUMS` too: a CycloneDX SBOM of the Rust dependencies, which you
can download and check the same way.
