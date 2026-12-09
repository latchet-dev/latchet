// Command api is a small HTTP service. BUG: the node is never shut down.
package main

import (
	"context"
	"log"
	"net/http"
	"time"

	"latchet.dev/latchet"
)

func main() {
	node, err := latchet.Up(context.Background(), latchet.Options{Name: "api", StateDir: "/tmp/latchet-state-api"})
	if err != nil {
		log.Fatal(err)
	}
	listener, err := node.Listen(8000)
	if err != nil {
		log.Fatal(err)
	}
	if err := http.Serve(listener, nil); err != nil {
		log.Fatal(err)
	}
	// BUG: no signal handling and no node.Close(); a stopped process leaves the
	// node registered until the server reaps it.
	time.Sleep(time.Hour)
}
