// Command memory is the Go node the sdk-memory scenario measures.
//
// It joins the network from LATCHET_JOIN, then does one job per step and waits
// for the scenario to release the next step by creating a file in the control
// directory, so the scenario can read this process's memory between the steps:
// open the connections to an echo service, echo the bytes over one more stream
// and close every stream. With --transfers above 1 it then echoes the bytes
// again over a fresh stream for each further step file transferN, printing
// closed-N, so the scenario can tell a one-time growth from a leak. Then it exits.
//
// Usage: memory --target echo --port 9400 --ctl-dir DIR [--connections 100] [--bytes N] [--transfers 1]
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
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

func die(stage string, err error) {
	emit(map[string]any{"event": "error", "stage": stage, "error": err.Error()})
	os.Exit(1)
}

func waitFor(dir, name string) {
	for {
		if _, err := os.Stat(filepath.Join(dir, name)); err == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// open dials the echo service and proves the stream carries a byte both ways.
// The first dial can run before the network map lists the service, so it is
// retried for a while.
func open(node *latchet.Node, target string, port uint16) (net.Conn, error) {
	deadline := time.Now().Add(2 * time.Minute)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		conn, err := node.Dial(ctx, target, port)
		cancel()
		if err == nil {
			buffer := make([]byte, 1)
			if _, err = conn.Write([]byte("x")); err == nil {
				_, err = conn.Read(buffer)
			}
			if err == nil {
				return conn, nil
			}
			conn.Close()
		}
		if time.Now().After(deadline) {
			return nil, err
		}
		time.Sleep(500 * time.Millisecond)
	}
}

func main() {
	target := flag.String("target", "", "echo member to dial")
	port := flag.Int("port", 0, "echo port")
	ctl := flag.String("ctl-dir", "", "directory the scenario creates step files in")
	connections := flag.Int("connections", 100, "connections to hold")
	total := flag.Int("bytes", 100*1024*1024, "bytes to echo")
	transfers := flag.Int("transfers", 1, "echo transfers to run, one per step file")
	name := flag.String("name", "gomemory", "node name")
	flag.Parse()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	node, err := latchet.Up(ctx, latchet.Options{Name: *name, Ephemeral: true, Timeout: 2 * time.Minute})
	cancel()
	if err != nil {
		die("up", err)
	}
	defer node.Close()
	emit(map[string]any{"event": "joined"})

	waitFor(*ctl, "conns")
	held := make([]net.Conn, 0, *connections)
	for i := 0; i < *connections; i++ {
		conn, err := open(node, *target, uint16(*port))
		if err != nil {
			die("dial", err)
		}
		held = append(held, conn)
	}
	emit(map[string]any{"event": "connections-open", "count": len(held)})

	for round := 1; round <= *transfers; round++ {
		step := "transfer"
		event := "closed"
		if round > 1 {
			step = fmt.Sprintf("transfer%d", round)
			event = fmt.Sprintf("closed-%d", round)
		}
		waitFor(*ctl, step)
		conn, err := open(node, *target, uint16(*port))
		if err != nil {
			die("dial", err)
		}
		go func() {
			chunk := make([]byte, 64*1024)
			for sent := 0; sent < *total; {
				size := len(chunk)
				if *total-sent < size {
					size = *total - sent
				}
				if _, err := conn.Write(chunk[:size]); err != nil {
					return
				}
				sent += size
			}
		}()
		buffer := make([]byte, 64*1024)
		received := 0
		for received < *total {
			read, err := conn.Read(buffer)
			received += read
			if err != nil {
				break
			}
		}
		conn.Close()
		if round == 1 {
			for _, other := range held {
				other.Close()
			}
		}
		if received != *total {
			die("echo", fmt.Errorf("echoed %d of %d bytes", received, *total))
		}
		emit(map[string]any{"event": event, "echoed_bytes": received})
	}

	waitFor(*ctl, "quit")
}
