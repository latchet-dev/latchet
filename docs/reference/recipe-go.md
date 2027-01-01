<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
# Recipe: a Go service on the network

This recipe adds one node to a Go HTTP service and publishes the port it serves. The SDK hands you standard `net.Conn` and `net.Listener` values, so `net/http`, `database/sql` drivers, and gRPC servers work unchanged.

## 1. Install the Go SDK

Add the published Go module (`v0.2.1` or newer; `v0.2.0` is retracted):

```sh
go get latchet.dev/latchet@v0.2.8
```

The module carries the prebuilt static library for Linux (`amd64`, `arm64`, `riscv64`) and macOS (`amd64`, `arm64`). `go build` needs only `CGO_ENABLED=1` and a C compiler, not a Rust toolchain. Releases after `v0.2.3` also build with `CGO_ENABLED=0`, without the library and without a C compiler. See [Installing an SDK](install-sdk.md) for offline archives or building from source.

## 2. Join and serve

```go
package main

import (
	"context"
	"log"
	"net/http"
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

// routes is the service's own handler.
func routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok\n"))
	})
	return mux
}
```

The join key comes from `LATCHET_JOIN` when `Options.JoinToken` is empty. Create the key under **Join keys** in the panel (https://app.latchet.dev), and keep it in the environment or a secret store. Never put it in `main.go`, a test fixture or a committed `.env`.

`node.Listen` publishes the same port number the HTTP server would use, so peers
address `api:8000`. The process opens no host port.

If the application must keep a normal listener as well (a health probe from the
host, for example), bind that one to `127.0.0.1` and publish the port with
`node.Expose(8000, "127.0.0.1:8000")`. For a process that already has an HTTP
server, this is the smaller change:

```go
if err := node.Expose(8000, "127.0.0.1:8000"); err != nil {
	log.Fatal(err)
}
```

## 3. Reach other members

```go
// A member's published port (import "latchet.dev/latchet/latchethttp").
response, err := latchethttp.Client(node).Get("http://billing.latchet.internal:8080/health")

// A database driver: dial through the node and hand the connection over.
raw, err := node.Dial(ctx, "db", 5432)
```

For a library that insists on a host and port, `node.Forward(15432, "db", 5432)`
opens `127.0.0.1:15432` and the client connects to `127.0.0.1`.

## 4. Build the image

With cgo, the library on Linux needs glibc: Alpine, musl and `scratch` images do
not work. Build and run on Debian or another glibc distribution:

```Dockerfile
FROM golang:1.25-bookworm AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=1 go build -o /app .

FROM debian:bookworm-slim
COPY --from=build /app /app
WORKDIR /data
ENTRYPOINT ["/app"]
```

After `v0.2.3` you can build with `CGO_ENABLED=0` instead, in any Go image. The
binary is static and also runs in an image built `FROM scratch`.

Pass `LATCHET_JOIN` at runtime, and mount a volume at `/data/latchet-state` if
the node must keep its identity across restarts.

## 5. Draft the policy

The service needs rules for its callers and for the services it dials, plus a
deny test:

```json
{
  "rules": [
    {"src": ["node:web"], "dst": ["node:api"], "ports": ["tcp:8000"]},
    {"src": ["node:api"], "dst": ["node:db"], "ports": ["tcp:5432"]}
  ],
  "tests": [
    {"src": "node:web", "dst": "node:api", "port": "tcp:8000", "expect": "allow"},
    {"src": "node:web", "dst": "node:api", "port": "tcp:22", "expect": "deny"}
  ],
  "endpoints": []
}
```

Submit the draft as a proposal under **Access** in the panel or through the API. A person reviews the diff and selects **Approve and apply** (see [Policy guide](policy-guide.md#how-to-draft)).

## 6. Verify

From another node that the policy allows to reach `api:8000` (for example `web`, not `api` itself and not reusing `api`'s SDK state directory):

```sh
latchet doctor --json --connect api:8000     # a real dial from a calling peer
```

On the Go service repository:

```sh
go test ./...                               # the project's own tests
```

Check that the service opens no host socket and that project changes contain
no join key or node state.

## What goes wrong

| Symptom | Cause | Fix |
|---|---|---|
| `undefined: C.latchet_...` or a missing archive | a platform without a prebuilt library or a stale `replace` line in `go.mod` | use `go get latchet.dev/latchet@v0.2.8` on Linux or macOS, and remove any local `replace` line; see [Installing an SDK](install-sdk.md) |
| a link error after an SDK update | the Go build cache kept the old archive | run `go clean -cache` and rebuild |
| the build fails with `CGO_ENABLED=0` | `v0.2.3` and older need cgo and a C toolchain | use a newer release, or keep `CGO_ENABLED=1` and install gcc in the build stage |
| `unsupported` from `AttachPacket`, `Input`, or `PacketConfig` in a build without cgo | packet mode needs the native library | build with `CGO_ENABLED=1`; see [Builds](api-go.md#builds) |
| `undefined reference to 'fstat64'` (or `open64`, `mmap64`) when linking | the build image uses musl (Alpine) | build on a glibc image such as `golang:1.25-bookworm` |
| `exec /app: no such file or directory` at start | the runtime image has no glibc (Alpine, `scratch`) | run on `debian:bookworm-slim` or another glibc image |
| the process exits right after joining | the only work was the node; nothing kept the process alive | `http.Serve` or another blocking call keeps it running |
| `policy_denied` or `not_found` on a dial | no rule for this source, destination and port | add a rule for this source, destination and port and have it approved; do not widen the bind or add a tunnel |
| `port_not_published` | the destination does not publish the port | publish it on the destination, or dial the port it does serve |
| the node changes name after a restart | no `StateDir`, so the identity is new each time | give the process a state directory outside the repository |
