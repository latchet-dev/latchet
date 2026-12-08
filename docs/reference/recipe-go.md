<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Recipe: a Go service on the network

A Go process joins by importing `latchet.dev/latchet` and receives standard `net.Conn` and `net.Listener` values, so `net/http`, `database/sql` drivers, and gRPC servers work unchanged. This recipe adds one node to a Go HTTP service and publishes the port it serves.

## 1. Install the Go SDK

Install the Go package and native library from [SDK installation](install-sdk.md) and point `go.mod` at the unpacked SDK path (or your vendored `third_party/latchet-go` directory):

```text
require latchet.dev/latchet v0.0.0

replace latchet.dev/latchet => /path/to/latchet-go
```

Keep `CGO_ENABLED=1` with a C toolchain installed when building.

## 2. Join and serve

```go
package main

import (
	"context"
	"log"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"latchet.dev/latchet"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	node, err := latchet.Up(ctx, latchet.Options{
		Name:     "api",
		StateDir: "./latchet-state", // keeps the key and the identity across runs
		Timeout:  30 * time.Second,
	})
	if err != nil {
		log.Fatal(err)
	}
	defer node.Close()

	// tcp:8000 is published inside the network; the process keeps serving HTTP.
	listener, err := node.Listen(8000)
	if err != nil {
		log.Fatal(err)
	}

	server := &http.Server{Handler: routes()}
	go func() {
		if err := server.Serve(listener); err != nil && err != http.ErrServerClosed {
			log.Fatal(err)
		}
	}()

	<-ctx.Done()
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_ = server.Shutdown(shutdown)
}
```

The join key comes from `LATCHET_JOIN` when `Options.JoinToken` is empty. Keep
it in the environment or a secret store; never in `main.go`, a test fixture or a
committed `.env`.

`node.Listen` publishes the port over the same number the HTTP server would use,
so peers address `api:8000`. The process opens no host port. If the application must keep a normal listener as well (a
health probe from the host, for example), bind that one to `127.0.0.1` and
publish the overlay port with `node.Expose(8000, "127.0.0.1:8000")`.

For a process that already has an HTTP server, `node.Expose` plus the existing
loopback listen is the smaller change:

```go
if err := node.Expose(8000, "127.0.0.1:8000"); err != nil {
	log.Fatal(err)
}
```

## 3. Reach other members

```go
// A member's published port.
response, err := node.HTTPClient().Get("http://billing.latchet.internal:8080/health")

// A database driver: dial through the node and hand the connection over.
raw, err := node.Dial(ctx, "db", 5432)
```

For a library that insists on a host and port, `node.Forward(15432, "db", 5432)`
opens `127.0.0.1:15432` and the client connects to `127.0.0.1`.

## 4. Build the image

Build the service with cgo enabled in a stage that contains a C toolchain and
the SDK archive for the target OS and architecture. Copy the linked service
binary into the runtime image. Pass `LATCHET_JOIN` at startup, never at build
time, and mount the state directory if the node must keep its identity across
restarts.

## 5. Draft the policy

The service needs rules for its callers and for the services it dials, plus a
deny test:

```json
{"rules": [{"src": ["node:web"], "dst": ["node:api"], "ports": ["tcp:8000"]},
           {"src": ["node:api"], "dst": ["node:db"], "ports": ["tcp:5432"]}],
 "tests": [{"src": "node:web", "dst": "node:api", "port": "tcp:8000", "expect": "allow"},
           {"src": "node:web", "dst": "node:api", "port": "tcp:22", "expect": "deny"}],
 "endpoints": []}
```

Hand the operator the draft and the [review steps](workflow.md#5-hand-the-draft-to-the-human).

## 6. Verify

```sh
latchet doctor --json --connect api:8000     # a real dial through the network
go test ./...                               # the project's own tests
```

Check that the service opens no host socket and that project changes contain
no join key or node state.

## What goes wrong

| Symptom | Cause | Fix |
|---|---|---|
| `undefined: C.latchet_...` or a missing archive | SDK archive missing or wrong `replace` path | follow [Installing an SDK](install-sdk.md) and verify the `replace` path in `go.mod` |
| a link error after an SDK update | the Go build cache kept the old archive | run `go clean -cache` and rebuild |
| the build fails with `CGO_ENABLED=0` | the module needs cgo and a C toolchain | keep `CGO_ENABLED=1` and install gcc in the build stage |
| the process exits right after joining | the only work was the node; nothing kept the process alive | `http.Serve` or another blocking call keeps it running |
| `policy_denied` on a dial | no rule for this source, destination and port | ask the human for a rule; do not widen the bind or add a tunnel |
| `port_not_published` | the destination does not publish the port | publish it on the destination, or dial the port it does serve |
| the node changes name after a restart | no `StateDir`, so the identity is new each time | give the process a state directory outside the repository |
