# Latchet

Latchet is a private network for programs. A program that uses the Latchet
library joins your network and can reach the services you allow on other
machines. It runs as a normal user and opens no port to the internet.
Traffic is end-to-end encrypted with a post-quantum hybrid key exchange
(X25519 plus ML-KEM-768). A port that is not published is unreachable. Who can
reach a published port is set by the access rules. The first network the hosted
panel creates starts with a rule that lets every node reach every other node (a
self-hosted network from `latchet-server init` starts the same way). A network
created through the hosted API starts with no rule.

## Connect a machine

No join key is needed. Run one command, then confirm in the browser.

- [Add a machine to your network](operator/install.md): Linux, macOS and Windows.

## Use it in a program

A program joins with a join key from the panel.

- [Quick start](quickstart.md): join two Python processes to a hosted network and reach one from the other.
- [Add the SDK to a program](reference/install-sdk.md): install from pip, npm, cargo or go get. The Kotlin (Android) and Swift (iOS) bindings need to be built from source.
- Working with a coding agent? [Give it this guide](AGENT.md).

## Common tasks

- [Let one program reach another](reference/policy-guide.md)
- [Give a service a name](reference/recipe-split-domain.md)
- [Put a private TCP or UDP service behind your own public reverse proxy](reference/recipe-public-tcp-udp.md)
- [Run in Kubernetes](operator/kubernetes.md)
- [Fix a problem](troubleshooting.md)

## Self-hosted

- [Run your own server](operator/server.md#run-a-server): run the control server and relay yourself.

## Reference

[CLI](reference/cli.md) · [Error codes](reference/error-codes.md) ·
[Protocol specification](spec/README.md) · [Threat model](threat-model.md) ·
[Size and memory](resource-usage.md) · [Verify a download](verify.md)
