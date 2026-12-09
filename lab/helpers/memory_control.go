// Control for the Go SDK memory probe: the same steps over plain net sockets
// to an external echo server on loopback, with no Latchet. The scenario
// subtracts this process's readings from the SDK's, so memory the Go runtime
// holds after moving data is not charged to the SDK.
//
// Usage: memory_control CTL_DIR [CONNECTIONS] [BYTES] [PORT]
// Prints one JSON line per step: joined, connections-open, closed. Each step
// after the first starts when the matching file appears in CTL_DIR.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

const chunk = 64 * 1024

func emit(row map[string]any) {
	line, _ := json.Marshal(row)
	os.Stdout.Write(append(line, '\n'))
}

func waitFor(ctl, name string) {
	for {
		if _, err := os.Stat(filepath.Join(ctl, name)); err == nil {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
}

func arg(index int, fallback int) int {
	if len(os.Args) > index {
		if value, err := strconv.Atoi(os.Args[index]); err == nil {
			return value
		}
	}
	return fallback
}

func openEcho(address string) net.Conn {
	conn, err := net.Dial("tcp", address)
	if err != nil {
		panic(err)
	}
	reply := make([]byte, 1)
	if _, err := conn.Write([]byte("x")); err != nil {
		panic(err)
	}
	if _, err := io.ReadFull(conn, reply); err != nil || reply[0] != 'x' {
		panic("the echo server did not answer")
	}
	return conn
}

func main() {
	ctl := os.Args[1]
	connections := arg(2, 100)
	total := arg(3, 100*1024*1024)
	port := arg(4, 19400)

	address := fmt.Sprintf("127.0.0.1:%d", port)
	emit(map[string]any{"event": "joined"})

	waitFor(ctl, "conns")
	held := make([]net.Conn, 0, connections)
	for i := 0; i < connections; i++ {
		held = append(held, openEcho(address))
	}
	emit(map[string]any{"event": "connections-open", "count": len(held)})

	waitFor(ctl, "transfer")
	conn := openEcho(address)
	go func() {
		buffer := make([]byte, chunk)
		for sent := 0; sent < total; {
			size := min(chunk, total-sent)
			if _, err := conn.Write(buffer[:size]); err != nil {
				return
			}
			sent += size
		}
	}()
	received := 0
	buffer := make([]byte, chunk)
	for received < total {
		n, err := conn.Read(buffer)
		received += n
		if err != nil {
			break
		}
	}
	conn.Close()
	for _, other := range held {
		other.Close()
	}
	emit(map[string]any{"event": "closed", "echoed_bytes": received})
	waitFor(ctl, "quit")
	if received != total {
		os.Exit(1)
	}
}
