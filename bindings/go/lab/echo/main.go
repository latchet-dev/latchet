// Command echo is the Go node the lab scenarios use.
//
// It joins the network from LATCHET_JOIN, optionally publishes an echo port and
// an HTTP port, prints one JSON line per step and exits after the requested
// lifetime.
//
// Usage: echo --port 9210 [--http-port 9211] [--name goecho] [--seconds 300]
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"latchet.dev/latchet"
)

func emit(value any) {
	text, err := json.Marshal(value)
	if err != nil {
		fmt.Fprintf(os.Stderr, "encoding the event: %v\n", err)
		return
	}
	fmt.Println(string(text))
}

func main() {
	port := flag.Int("port", 9210, "published echo port")
	httpPort := flag.Int("http-port", 0, "published HTTP port, 0 for none")
	name := flag.String("name", "goecho", "node name")
	seconds := flag.Int("seconds", 300, "how long to stay up")
	flag.Parse()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	node, err := latchet.Up(ctx, latchet.Options{Name: *name, Ephemeral: true, Timeout: 2 * time.Minute})
	if err != nil {
		emit(map[string]any{"event": "error", "stage": "up", "error": err.Error()})
		os.Exit(1)
	}
	defer node.Close()

	listener, err := node.Listen(uint16(*port))
	if err != nil {
		emit(map[string]any{"event": "error", "stage": "listen", "error": err.Error()})
		os.Exit(1)
	}
	actualName, _ := node.Name()
	emit(map[string]any{
		"event":   "listening",
		"name":    actualName,
		"port":    listener.Port(),
		"version": latchet.Version(),
		"node_id": nodeID(node),
	})
	go echoLoop(listener)

	if *httpPort != 0 {
		httpListener, err := node.Listen(uint16(*httpPort))
		if err != nil {
			emit(map[string]any{"event": "error", "stage": "listen-http", "error": err.Error()})
			os.Exit(1)
		}
		emit(map[string]any{"event": "http-listening", "port": httpListener.Port()})
		go serveHTTP(httpListener)
	}

	time.Sleep(time.Duration(*seconds) * time.Second)
	emit(map[string]any{"event": "stopping"})
}

func nodeID(node *latchet.Node) string {
	status, err := node.Status()
	if err != nil {
		return ""
	}
	return status.NodeID
}

func echoLoop(listener net.Listener) {
	for {
		conn, err := listener.Accept()
		if err != nil {
			emit(map[string]any{"event": "accept-error", "error": err.Error()})
			return
		}
		go echo(conn)
	}
}

func echo(conn net.Conn) {
	defer conn.Close()
	peer := ""
	if latchetConn, ok := conn.(*latchet.Conn); ok {
		peer = latchetConn.Peer().Name
	}
	emit(map[string]any{"event": "accepted", "peer": peer})
	written, err := io.Copy(conn, conn)
	if closer, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = closer.CloseWrite()
	}
	emit(map[string]any{"event": "echoed", "bytes": written, "error": errorText(err)})
}

func serveHTTP(listener net.Listener) {
	serveErr := http.Serve(listener, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		peer := ""
		if latchetConn, ok := request.Context().Value(peerKey{}).(string); ok {
			peer = latchetConn
		}
		writer.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(writer, "{\"ok\":true,\"path\":%q,\"peer\":%q}\n", request.URL.Path, peer)
	}))
	if serveErr != nil {
		emit(map[string]any{"event": "http-error", "error": serveErr.Error()})
	}
}

type peerKey struct{}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
