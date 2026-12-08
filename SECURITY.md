# Security

## Supported versions

| Version | Supported |
| --- | --- |
| Latest `0.1.x` release | Yes |
| Older releases | No |

## Reporting a vulnerability

Report vulnerabilities only through GitHub Private Vulnerability Reporting on
the affected repository under `https://github.com/latchet-dev`:

- Core, CLI, SDKs, and protocol: <https://github.com/latchet-dev/latchet/security/advisories/new>
- Control server and relay: <https://github.com/latchet-dev/latchet-server/security/advisories/new>
- Go SDK: <https://github.com/latchet-dev/latchet-go/security/advisories/new>
- Documentation: <https://github.com/latchet-dev/latchet-docs/security/advisories/new>
- Agent skill: <https://github.com/latchet-dev/latchet-skills/security/advisories/new>

Open the repository's **Security** tab on GitHub and select **Report a
vulnerability**. No security email address is monitored, and public issues or
pull requests must not be opened for unpatched vulnerabilities.

Include the affected component and version (`latchet --version` or SDK version),
expected impact, and minimal reproduction steps. Remove join keys, API keys,
and private keys from logs or fixtures before attaching them.

## Disclosure

Public disclosure is coordinated with the reporter after a fix is released and
an advisory is published.
