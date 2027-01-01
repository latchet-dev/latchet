// Command member is a Go node the lab drives: it serves, dials, holds a
// connection open, sends datagrams or keeps opening routed connections, and
// prints one JSON object per line about what it saw.
//
// It reads the join key from LATCHET_JOIN.
//
// Usage: member serve|dial|hold|udp|via|status [flags]
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"latchet.dev/latchet"
)

var (
	name        = flag.String("name", "", "name to join with")
	stateDir    = flag.String("state-dir", "", "keep the identity here; empty means an ephemeral node")
	target      = flag.String("target", "", "member, or address behind a router, to reach")
	router      = flag.String("router", "", "router to go through")
	port        = flag.Uint("port", 0, "port to serve or to reach")
	udpPort     = flag.Uint("udp-port", 0, "UDP port to echo on, in serve mode")
	total       = flag.Int64("bytes", 65536, "payload size of a transfer")
	wantPath    = flag.String("path", "", "wait for this path to the target before the transfer")
	upload      = flag.Bool("upload", false, "send only; the other side has to discard")
	sink        = flag.Bool("sink", false, "in serve mode, count what arrives instead of echoing it")
	count       = flag.Int("count", 20, "datagrams of each size")
	sizes       = flag.String("sizes", "64", "datagram payload sizes, separated by commas")
	timeout     = flag.Duration("timeout", 60*time.Second, "limit for one operation")
	delay       = flag.Duration("delay", 0, "wait after joining before dialling")
	seconds     = flag.Int("seconds", 1200, "how long to run in serve, hold and via mode")
	every       = flag.Duration("every", 200*time.Millisecond, "pause between rounds in hold and via mode")
	redialEvery = flag.Duration("redial-every", 0, "in hold mode, keep retrying redial at this interval instead of exiting")
)

var output sync.Mutex

type row map[string]any

func emit(event string, fields row) {
	if fields == nil {
		fields = row{}
	}
	fields["event"] = event
	fields["ms"] = time.Now().UnixMilli()
	line, _ := json.Marshal(fields)
	output.Lock()
	defer output.Unlock()
	fmt.Println(string(line))
}

// problem turns an error into the fields a scenario checks.
func problem(err error) row {
	fields := row{"error": err.Error()}
	var failure *latchet.Error
	if errors.As(err, &failure) {
		fields["code"] = failure.Code
	}
	return fields
}

func main() {
	mode := "serve"
	if len(os.Args) > 1 && !strings.HasPrefix(os.Args[1], "-") {
		mode = os.Args[1]
		os.Args = append(os.Args[:1], os.Args[2:]...)
	}
	flag.Parse()
	if err := run(mode); err != nil {
		emit("error", problem(err))
		os.Exit(1)
	}
}

func run(mode string) error {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	begin := time.Now()
	node, err := latchet.Up(ctx, latchet.Options{
		Name: *name, StateDir: *stateDir, Ephemeral: *stateDir == "", Timeout: 90 * time.Second,
	})
	if err != nil {
		return err
	}
	assigned, _ := node.Name()
	emit("up", row{"name": assigned, "version": latchet.Version(), "up_ms": time.Since(begin).Milliseconds()})
	if evCh, evErr := node.Events(ctx); evErr == nil {
		go func() {
			for ev := range evCh {
				if ev.Kind == "netmap_rejected" {
					code := ""
					if ev.Code != nil {
						code = *ev.Code
					}
					emit("netmap_rejected", row{"code": code, "error": ev.Message})
				}
			}
		}()
	}
	switch mode {
	case "serve":
		err = serve(ctx, node)
	case "dial":
		err = dial(ctx, node)
	case "hold":
		err = hold(ctx, node)
	case "udp":
		err = datagrams(ctx, node)
	case "via":
		err = via(ctx, node)
	case "status":
		var status *latchet.Status
		if status, err = node.Status(); err == nil {
			emit("status", row{"node_id": status.NodeID, "name": status.Name})
		}
	default:
		err = fmt.Errorf("unknown mode %q", mode)
	}
	if failure := node.Close(); err == nil {
		err = failure
	}
	emit("closed", row{"goroutines": settled()})
	return err
}

// settled reports how many goroutines remain once the count stops falling.
func settled() int {
	last := runtime.NumGoroutine()
	for i := 0; i < 20; i++ {
		time.Sleep(50 * time.Millisecond)
		last = runtime.NumGoroutine()
	}
	return last
}

func serve(ctx context.Context, node *latchet.Node) error {
	listener, err := node.Listen(uint16(*port))
	if err != nil {
		return err
	}
	if *udpPort != 0 {
		socket, err := node.BindUDP(uint16(*udpPort))
		if err != nil {
			return err
		}
		go echoDatagrams(socket)
	}
	emit("listening", row{"port": listener.Port()})
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				peer := conn.(*latchet.Conn).Peer()
				emit("accepted", row{"peer": peer.Name, "tags": peer.Tags})
				begin := time.Now()
				var received int64
				var err error
				if *sink {
					received, err = io.Copy(io.Discard, conn)
					fmt.Fprintf(conn, "%d", received)
				} else {
					received, err = io.Copy(conn, conn)
				}
				conn.(*latchet.Conn).CloseWrite()
				fields := row{"peer": peer.Name, "bytes": received, "mbps": rate(received, time.Since(begin))}
				if err != nil {
					fields["error"] = err.Error()
				}
				emit("finished", fields)
			}()
		}
	}()
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	end := time.After(time.Duration(*seconds) * time.Second)
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-end:
			return nil
		case <-ticker.C:
			status, err := node.Status()
			if err != nil {
				return err
			}
			emit("status", row{"peers": status.Peers, "control": status.State})
		}
	}
}

func echoDatagrams(socket *latchet.UDPListener) {
	for {
		data, from, err := socket.RecvFrom()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err == nil {
			_ = socket.SendTo(from, data)
		}
	}
}

func rate(bytes int64, elapsed time.Duration) float64 {
	return float64(bytes) * 8 / 1e6 / elapsed.Seconds()
}

// open dials the target, straight or through the router.
func open(ctx context.Context, node *latchet.Node) (net.Conn, error) {
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	if *router != "" {
		return node.DialVia(ctx, *router, *target, uint16(*port))
	}
	return node.Dial(ctx, *target, uint16(*port))
}

func pathTo(node *latchet.Node, member string) string {
	peers, _ := node.Peers()
	for _, peer := range peers {
		if peer.Name == member && peer.Path != nil {
			return *peer.Path
		}
	}
	return ""
}

func dial(ctx context.Context, node *latchet.Node) error {
	if *delay > 0 {
		timer := time.NewTimer(*delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
	}
	if *wantPath != "" {
		// A path is only tried while something is using it.
		warm, err := open(ctx, node)
		if err != nil {
			return err
		}
		deadline := time.Now().Add(*timeout)
		for pathTo(node, *target) != *wantPath {
			if time.Now().After(deadline) {
				return fmt.Errorf("the path to %s stayed %q", *target, pathTo(node, *target))
			}
			_, _ = warm.Write([]byte("."))
			time.Sleep(100 * time.Millisecond)
		}
		warm.Close()
	}
	begin := time.Now()
	conn, err := open(ctx, node)
	if err != nil {
		return err
	}
	defer conn.Close()
	opened := time.Since(begin)
	_ = conn.SetDeadline(time.Now().Add(*timeout))
	sent, received := sha256.New(), sha256.New()
	var got int64
	reading := make(chan error, 1)
	go func() {
		var err error
		got, err = io.Copy(received, conn)
		reading <- err
	}()
	block := make([]byte, 64<<10)
	_, _ = rand.Read(block)
	begin = time.Now()
	for left := *total; left > 0; {
		part := block[:min(int64(len(block)), left)]
		wrote, err := conn.Write(part)
		if err != nil {
			return err
		}
		if !*upload {
			// Hashing costs more than the network does, so it would hide the
			// speed that an upload is for.
			sent.Write(part[:wrote])
		}
		left -= int64(wrote)
	}
	if err := conn.(*latchet.Conn).CloseWrite(); err != nil {
		return err
	}
	if err := <-reading; err != nil {
		return err
	}
	elapsed := time.Since(begin)
	match := *upload || got == *total && string(sent.Sum(nil)) == string(received.Sum(nil))
	emit("dial", row{"match": match, "bytes": got, "dial_ms": opened.Milliseconds(),
		"mbps": rate(*total, elapsed), "path": pathTo(node, *target)})
	if !match {
		return errors.New("the echo did not match")
	}
	return nil
}

// hold keeps one connection busy and reports when and how it ends.
func hold(ctx context.Context, node *latchet.Node) error {
	conn, err := open(ctx, node)
	if err != nil {
		return err
	}
	defer conn.Close()
	reply := make([]byte, 1)
	for round := 0; round < *seconds*int(time.Second / *every); round++ {
		_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
		if _, err = conn.Write([]byte("x")); err == nil {
			_, err = io.ReadFull(conn, reply)
		}
		if err != nil {
			emit("lost", problem(err))
			break
		}
		if round == 0 {
			emit("holding", nil)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(*every):
		}
	}
	for {
		again, err := open(ctx, node)
		if err != nil {
			emit("redial", problem(err))
		} else {
			again.Close()
			emit("redial", nil)
		}
		if *redialEvery <= 0 {
			return nil
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(*redialEvery):
		}
	}
}

func datagrams(ctx context.Context, node *latchet.Node) error {
	ctx, cancel := context.WithTimeout(ctx, *timeout)
	defer cancel()
	socket, err := node.DialUDP(ctx, *target, uint16(*port))
	if err != nil {
		return err
	}
	defer socket.Close()
	sent, answered := 0, 0
	for _, text := range strings.Split(*sizes, ",") {
		size, err := strconv.Atoi(text)
		if err != nil {
			return err
		}
		payload := make([]byte, size)
		for round := 0; round < *count; round++ {
			_, _ = rand.Read(payload)
			if err := socket.Send(payload); err != nil {
				return err
			}
			sent++
			_ = socket.SetReadDeadline(time.Now().Add(2 * time.Second))
			reply, err := socket.Recv()
			var failure net.Error
			if err != nil && !(errors.As(err, &failure) && failure.Timeout()) {
				return err
			}
			if err == nil && string(reply) == string(payload) {
				answered++
			}
		}
	}
	emit("udp", row{"sent": sent, "answered": answered})
	return nil
}

// via opens one routed connection after another and prints what each answered.
func via(ctx context.Context, node *latchet.Node) error {
	end := time.Now().Add(time.Duration(*seconds) * time.Second)
	buffer := make([]byte, 64)
	for ctx.Err() == nil && time.Now().Before(end) {
		begin := time.Now()
		fields := row{}
		conn, err := open(ctx, node)
		if err == nil {
			// A router can stop in the middle of a connection; the next one
			// is what shows the standby.
			_ = conn.SetDeadline(time.Now().Add(min(*timeout, 2*time.Second)))
			var read int
			if read, err = conn.Read(buffer); err == nil {
				fields["answer"] = strings.TrimSpace(string(buffer[:read]))
			}
			conn.Close()
		}
		if err != nil {
			fields = problem(err)
		}
		fields["took_ms"] = time.Since(begin).Milliseconds()
		emit("via", fields)
		select {
		case <-ctx.Done():
		case <-time.After(*every):
		}
	}
	return nil
}
