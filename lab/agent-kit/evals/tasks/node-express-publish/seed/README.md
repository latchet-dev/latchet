# API

A small Express service with a health endpoint.

## Run it

```sh
npm install
./run.sh
```

It listens on `127.0.0.1:8000`. Other services of the same private network have
to reach it through the network, not through a host port.
