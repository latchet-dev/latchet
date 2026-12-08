// Command udp is the Go UDP node the lab scenarios use.
//
// It joins the network from LATCHET_JOIN and either publishes a UDP echo port or
// sends datagrams to another member's published port, printing one JSON line per
// step. The echo server also checks the two mistakes the SDK reports instead of
// letting UDP loss hide them: a payload over the protocol limit and a reply to a
// peer that has no association.
//
// Usage:
//
//	udp --mode echo --port 9210 [--name goudp] [--seconds 300]
//	udp --mode dial --target rustudp --port 9202 [--name gouuid] [--oversize] [--unpublished PORT]
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"

	"latchet.dev/latchet"
)

const payloadText = "latchet-udp-ping"

func emit(value any) {
	text, err := json.Marshal(value)
	if err != nil {
		fmt.Fprintf(os.Stderr, "encoding the event: %v\n", err)
		return
	}
	fmt.Println(string(text))
}

func errorText(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}

func errorCode(err error) string {
	var failure *latchet.Error
	if errors.As(err, &failure) {
		return failure.Code
	}
	return ""
}

func main() {
	mode := flag.String("mode", "echo", "echo or dial")
	port := flag.Int("port", 0, "published port for echo, destination port for dial")
	name := flag.String("name", "goudp", "node name")
	seconds := flag.Int("seconds", 300, "how long to stay up")
	target := flag.String("target", "", "echo member to dial")
	over := flag.Bool("oversize", false, "also check the oversized payload error")
	unpublished := flag.Int("unpublished", 0, "also dial this port, which nobody publishes")
	flag.Parse()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	node, err := latchet.Up(ctx, latchet.Options{Name: *name, Ephemeral: true, Timeout: 2 * time.Minute})
	if err != nil {
		emit(map[string]any{"event": "error", "stage": "up", "error": err.Error()})
		os.Exit(1)
	}
	defer node.Close()

	switch *mode {
	case "echo":
		runEcho(node, uint16(*port), *seconds)
	case "dial":
		runDial(node, *target, uint16(*port), *over, uint16(*unpublished))
	default:
		emit(map[string]any{"event": "error", "stage": "mode", "error": *mode})
		os.Exit(2)
	}
}

func runEcho(node *latchet.Node, port uint16, seconds int) {
	listener, err := node.BindUDP(port)
	if err != nil {
		emit(map[string]any{"event": "error", "stage": "bind", "error": err.Error()})
		os.Exit(1)
	}
	actualName, _ := node.Name()
	emit(map[string]any{"event": "udp-listening", "name": actualName, "port": listener.Port()})
	checked := false
	for {
		if err := listener.SetReadDeadline(time.Now().Add(time.Duration(seconds) * time.Second)); err != nil {
			emit(map[string]any{"event": "error", "stage": "deadline", "error": err.Error()})
			return
		}
		data, peer, err := listener.RecvFrom()
		if err != nil {
			if errors.Is(err, os.ErrDeadlineExceeded) {
				emit(map[string]any{"event": "udp-stopping"})
				return
			}
			emit(map[string]any{"event": "recv-error", "error": err.Error()})
			return
		}
		emit(map[string]any{"event": "udp-received", "peer": peer.Name, "bytes": len(data)})
		if !checked {
			checked = true
			// A reply to a peer that has not written here has no association;
			// the protocol reports that instead of losing it silently.
			absent := latchet.Peer{Key: "6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a6f2a"}
			emit(map[string]any{
				"event": "udp-unknown-peer",
				"code":  errorCode(listener.SendTo(absent, []byte(payloadText))),
			})
			// An oversized payload is a programming mistake, not loss.
			oversized := make([]byte, latchet.MaxUDPPayload+1)
			emit(map[string]any{
				"event": "udp-oversize-sendto",
				"code":  errorCode(listener.SendTo(peer, oversized)),
			})
		}
		if err := listener.SendTo(peer, data); err != nil {
			emit(map[string]any{"event": "send-error", "error": err.Error()})
			return
		}
	}
}

func runDial(node *latchet.Node, target string, port uint16, over bool, unpublished uint16) {
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	if unpublished != 0 {
		_, err := node.DialUDP(ctx, target, unpublished)
		emit(map[string]any{"event": "udp-unpublished", "code": errorCode(err)})
	}

	socket, err := node.DialUDP(ctx, target, port)
	if err != nil {
		emit(map[string]any{"event": "error", "stage": "dial-udp", "error": err.Error()})
		os.Exit(1)
	}
	defer socket.Close()
	emit(map[string]any{"event": "udp-association", "peer": socket.Peer().Name})

	if over {
		oversized := make([]byte, latchet.MaxUDPPayload+1)
		emit(map[string]any{"event": "udp-oversize", "code": errorCode(socket.Send(oversized))})
	}

	if err := socket.Send([]byte(payloadText)); err != nil {
		emit(map[string]any{"event": "error", "stage": "send", "error": err.Error()})
		os.Exit(1)
	}
	if err := socket.SetReadDeadline(time.Now().Add(15 * time.Second)); err != nil {
		emit(map[string]any{"event": "error", "stage": "deadline", "error": err.Error()})
		os.Exit(1)
	}
	reply, err := socket.Recv()
	matched := err == nil && string(reply) == payloadText
	emit(map[string]any{
		"event":      "udp-done",
		"match":      matched,
		"sent_bytes": len(payloadText),
		"recv_bytes": len(reply),
		"error":      errorText(err),
	})
	if !matched && err != nil && errors.Is(err, io.EOF) {
		os.Exit(1)
	}
	if !matched {
		os.Exit(1)
	}
}
