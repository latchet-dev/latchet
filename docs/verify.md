# Verify a release package

## What you need

1. **The release files**: the `.tar.gz` or `.zip` archive, `SHA256SUMS`, and
   `SHA256SUMS.sig` from `https://get.latchet.dev`.
2. **The release signers**: save these two lines as a file named
   `allowed_signers`. They are the public keys of the two hardware keys that
   sign Latchet releases; a signature from either one is accepted.

```text
release@latchet.dev namespaces="latchet-release" sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIIdP+lZJ55K4bDkvR9MRfmr0QooNqyuVJqs027wbepfbAAAAE3NzaDpsYXRjaGV0LXJlbGVhc2U=
release@latchet.dev namespaces="latchet-release" sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIK3f6ZovNmjW93a8EudhEaou9r/pnFWNfrS4Nq46NhnJAAAAE3NzaDpsYXRjaGV0LXJlbGVhc2U=
```

3. **`ssh-keygen`** from OpenSSH 8.2 or newer. It is already installed on
   macOS and current Linux systems. Windows 11 includes OpenSSH 8.6 or newer
   as an optional feature. A fresh Windows 10 includes OpenSSH 8.1, which is
   too old; Windows Update brings it to a newer version.

## Check the signature

```sh
ssh-keygen -Y verify -f allowed_signers -I release@latchet.dev -n latchet-release -s SHA256SUMS.sig < SHA256SUMS
```

A good signature prints `Good "latchet-release" signature for release@latchet.dev`.
Any other output means the files are not a Latchet release; do not install them.
On Windows, run the command in `cmd.exe`: PowerShell does not support `<`.

## Check the archive integrity

```sh
sha256sum -c --ignore-missing SHA256SUMS          # Linux
shasum -a 256 -c --ignore-missing SHA256SUMS      # macOS
```

Each file you downloaded must print `OK`. `--ignore-missing` skips the archives
for other platforms that you did not download.
