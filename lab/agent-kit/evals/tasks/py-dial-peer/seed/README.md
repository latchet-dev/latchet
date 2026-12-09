# Health consumer

Calls the `api` node's `/health` endpoint. The API is a node of the private
network that publishes `tcp:8000`; it is not reachable from this host's own
network.

## Run it

```sh
pip install -r requirements.txt
python3 consumer.py
```
