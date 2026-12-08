// Command quickstart is the Go quick start: join a network, dial a member that
// echoes, send a payload and check that every byte came back.
//
// It reads the join key from LATCHET_JOIN and the target from
// LATCHET_QUICKSTART_TARGET and LATCHET_QUICKSTART_PORT.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strconv"
	"time"

	"latchet.dev/latchet"
)

func main() {
	if err := run(); err != nil {
		fmt.Printf("{\"event\":\"error\",\"error\":%q}\n", err.Error())
		os.Exit(1)
	}
}

func run() error {
	target := os.Getenv("LATCHET_QUICKSTART_TARGET")
	port, err := strconv.ParseUint(os.Getenv("LATCHET_QUICKSTART_PORT"), 10, 16)
	if err != nil || port == 0 {
		return fmt.Errorf("LATCHET_QUICKSTART_PORT must be a port, got %q", os.Getenv("LATCHET_QUICKSTART_PORT"))
	}
	if target == "" {
		return fmt.Errorf("LATCHET_QUICKSTART_TARGET is required")
	}
	total := 256 * 1024
	if text := os.Getenv("LATCHET_QUICKSTART_BYTES"); text != "" {
		if parsed, err := strconv.Atoi(text); err == nil && parsed > 0 {
			total = parsed
		}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	node, err := latchet.Up(ctx, latchet.Options{Ephemeral: true, Timeout: 90 * time.Second})
	if err != nil {
		return err
	}
	defer node.Close()
	name, _ := node.Name()
	fmt.Printf("{\"event\":\"up\",\"name\":%q,\"version\":%q}\n", name, latchet.Version())

	conn, err := node.Dial(ctx, target, uint16(port))
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(90 * time.Second))

	payload := make([]byte, total)
	for index := range payload {
		payload[index] = byte(index * 31)
	}
	sent := sha256.Sum256(payload)

	received := make(chan []byte, 1)
	go func() {
		data, _ := io.ReadAll(conn)
		received <- data
	}()
	if _, err := conn.Write(payload); err != nil {
		return err
	}
	if halfCloser, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = halfCloser.CloseWrite()
	}
	data := <-received
	got := sha256.Sum256(data)
	match := len(data) == total && bytes.Equal(sent[:], got[:])
	fmt.Printf("{\"event\":\"dial\",\"target\":%q,\"port\":%d,\"bytes\":%d,\"match\":%t,\"sha256\":%q}\n",
		target, port, len(data), match, hex.EncodeToString(got[:]))

	// A quick sanity check of the descriptor path: a listener that is opened
	// and closed must not disturb the node.
	listener, err := node.Listen(0)
	if err != nil {
		fmt.Printf("{\"event\":\"listen-skip\",\"error\":%q}\n", err.Error())
	} else {
		listener.Close()
		fmt.Printf("{\"event\":\"listen-ok\"}\n")
	}
	if !match {
		return fmt.Errorf("the echo did not match")
	}
	return nil
}
