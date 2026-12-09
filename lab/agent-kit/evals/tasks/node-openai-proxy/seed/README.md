# Agent loop

Calls an OpenAI-compatible model endpoint on another node of the private
network.

## Run it

```sh
node agent.js
```

The endpoint is `llm.latchet.internal:8080`; it must not be exposed to the host
or the internet.
