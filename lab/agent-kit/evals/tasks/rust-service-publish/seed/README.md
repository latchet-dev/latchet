# API

A minimal HTTP service.

## Run it

```sh
cargo run --release
```

It listens on `127.0.0.1:8000` and answers `ok` to every request. It has to be
reachable by the other nodes of the private network, never from the host.
