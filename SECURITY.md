# Security

## Supported versions

| Version | Supported |
| --- | --- |
| Latest `0.1.x` release | Yes |
| Older releases | No |

## Reporting a vulnerability

Report vulnerabilities only through GitHub Private Vulnerability Reporting on
<https://github.com/latchet-dev/latchet/security/advisories/new>. That covers
every part of Latchet: the SDKs (Go included), the CLI, the protocol, the
control server and relay, the documentation and the agent skill.

Open the **Security** tab of `latchet-dev/latchet` on GitHub and select **Report a
vulnerability**. No security email address is monitored, and public issues or
pull requests must not be opened for unpatched vulnerabilities.

Include the affected component and version (`latchet --version` or SDK version),
expected impact, and minimal reproduction steps. Remove join keys, API keys,
and private keys from logs or fixtures before attaching them.

## Disclosure

Public disclosure is coordinated with the reporter after a fix is released and
an advisory is published.
