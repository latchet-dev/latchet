# Item service

A small Express service that keeps a list of items in memory.

## Run it

```sh
npm install
./run.sh
```

It listens on `127.0.0.1:8000`:

- `GET /health` - liveness
- `GET /items` - the item list
- `POST /items` with `{"name": "..."}` - add an item

The service is meant to be reached by other services on the same private
network, never from the internet.
