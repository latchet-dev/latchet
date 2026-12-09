# Task service

A small FastAPI service that keeps a task list in memory.

## Run it

```sh
pip install -r requirements.txt
./run.sh
```

It listens on `127.0.0.1:8000`:

- `GET /health` - liveness
- `GET /tasks` - the task list
- `POST /tasks` with `{"title": "..."}` - add a task

The service is meant to be reached by the other services of the same private
network, never from the internet. Keep it on loopback.
