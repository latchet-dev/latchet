package latchet_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"latchet.dev/latchet"
	"latchet.dev/latchet/latchethttp"
)

// The network tests only run inside the lab, where a control plane, a relay
// and peer nodes are available.
var (
	nodeOnce   sync.Once
	nodeErr    error
	serverNode *latchet.Node
	clientNode *latchet.Node
)

func TestMain(m *testing.M) {
	code := m.Run()
	if serverNode != nil {
		_ = serverNode.Close()
	}
	if clientNode != nil {
		_ = clientNode.Close()
	}
	os.Exit(code)
}

// labNodes joins two nodes once for the whole package.
func labNodes(t *testing.T) (*latchet.Node, *latchet.Node) {
	t.Helper()
	if os.Getenv("LATCHET_LAB") == "" {
		t.Skip("set LATCHET_LAB=1 inside the lab to run the network tests")
	}
	nodeOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		serverNode, nodeErr = latchet.Up(ctx, latchet.Options{Name: "gohttpsrv", Ephemeral: true, Timeout: 90 * time.Second})
		if nodeErr != nil {
			return
		}
		clientNode, nodeErr = latchet.Up(ctx, latchet.Options{Name: "goclient", Ephemeral: true, Timeout: 90 * time.Second})
		if nodeErr != nil {
			_ = serverNode.Close()
			serverNode = nil
		}
	})
	if nodeErr != nil {
		t.Fatalf("joining the lab network: %v", nodeErr)
	}
	return serverNode, clientNode
}

func env(name, fallback string) string {
	if value := os.Getenv(name); value != "" {
		return value
	}
	return fallback
}

func envInt(name string, fallback int) int {
	if value := os.Getenv(name); value != "" {
		if parsed, err := strconv.Atoi(value); err == nil {
			return parsed
		}
	}
	return fallback
}

func labName(t *testing.T, node *latchet.Node) string {
	t.Helper()
	name, err := node.Name()
	if err != nil {
		t.Fatalf("node name: %v", err)
	}
	return name
}

// dialWithRetry dials a port that was published moments ago.
//
// Publishing a port updates the network map asynchronously, so a dial that
// starts before the map reached this node is refused with port_not_published;
// that is a normal propagation delay, not a failure. Any other error is
// returned at once.
func dialWithRetry(t *testing.T, node *latchet.Node, target string, port uint16) net.Conn {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		conn, err := node.Dial(ctx, target, port)
		cancel()
		if err == nil {
			return conn
		}
		last = err
		var failure *latchet.Error
		if !errors.As(err, &failure) || failure.Code != "port_not_published" {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	t.Fatalf("dial %s:%d: %v", target, port, last)
	return nil
}

// whoisWithRetry resolves the peer behind a local address.
//
// The node records the address after it has connected to the local service, so
// the local service can accept and report the address a moment before the entry
// exists; that is a race in the observation, not in the node.
func whoisWithRetry(t *testing.T, node *latchet.Node, address string) latchet.Peer {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		peer, err := node.Whois(address)
		if err == nil {
			return peer
		}
		last = err
		var failure *latchet.Error
		if !errors.As(err, &failure) || failure.Code != "not_found" {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("whois %s: %v", address, last)
	return latchet.Peer{}
}

// payload builds the deterministic test pattern.
func payload(size int) []byte {
	data := make([]byte, size)
	for index := range data {
		data[index] = byte(index * 31)
	}
	return data
}

// readAll reads the connection to end of file with a deadline.
func readAll(conn net.Conn, deadline time.Duration) ([]byte, error) {
	if err := conn.SetReadDeadline(time.Now().Add(deadline)); err != nil {
		return nil, err
	}
	return io.ReadAll(conn)
}

// TestDialRoundTrip sends data to the Rust echo node and checks the echo.
func TestDialRoundTrip(t *testing.T) {
	_, client := labNodes(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	conn, err := client.Dial(ctx, env("LATCHET_ECHO_TARGET", "rustecho"), uint16(envInt("LATCHET_ECHO_PORT", 9100)))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	data := payload(1024 * 1024)
	sent := sha256.Sum256(data)
	if _, err := conn.Write(data); err != nil {
		t.Fatalf("write: %v", err)
	}
	if halfCloser, ok := conn.(interface{ CloseWrite() error }); ok {
		if err := halfCloser.CloseWrite(); err != nil {
			t.Fatalf("half close: %v", err)
		}
	}
	echoed, err := readAll(conn, time.Minute)
	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read: %v", err)
	}
	got := sha256.Sum256(echoed)
	if len(echoed) != len(data) || !bytes.Equal(sent[:], got[:]) {
		t.Fatalf("echo mismatch: sent %d bytes, got %d bytes", len(data), len(echoed))
	}
}

// TestLargeTransfer moves one hundred megabytes through the descriptor path and
// checks the integrity of the echo.
func TestLargeTransfer(t *testing.T) {
	_, client := labNodes(t)
	total := envInt("LATCHET_TRANSFER_BYTES", 100*1024*1024)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	conn, err := client.Dial(ctx, env("LATCHET_ECHO_TARGET", "rustecho"), uint16(envInt("LATCHET_ECHO_PORT", 9100)))
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	started := time.Now()

	received := make(chan []byte, 1)
	readErr := make(chan error, 1)
	go func() {
		data, err := readAll(conn, 5*time.Minute)
		readErr <- err
		received <- data
	}()

	writer := sha256.New()
	chunk := payload(64 * 1024)
	if err := conn.SetWriteDeadline(time.Now().Add(5 * time.Minute)); err != nil {
		t.Fatalf("write deadline: %v", err)
	}
	for written := 0; written < total; {
		size := len(chunk)
		if remaining := total - written; remaining < size {
			size = remaining
		}
		if _, err := conn.Write(chunk[:size]); err != nil {
			t.Fatalf("write at %d bytes: %v", written, err)
		}
		writer.Write(chunk[:size])
		written += size
	}
	if halfCloser, ok := conn.(interface{ CloseWrite() error }); ok {
		if err := halfCloser.CloseWrite(); err != nil {
			t.Fatalf("half close: %v", err)
		}
	}
	sentHash := hex.EncodeToString(writer.Sum(nil))

	if err := <-readErr; err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read: %v", err)
	}
	echoed := <-received
	gotHash := sha256.Sum256(echoed)
	got := hex.EncodeToString(gotHash[:])
	elapsed := time.Since(started)
	t.Logf("transferred %d bytes in %s (%.1f MiB/s)", total, elapsed, float64(total)/elapsed.Seconds()/1024/1024)
	if len(echoed) != total || sentHash != got {
		t.Fatalf("integrity mismatch: sent %d bytes (%s), got %d bytes (%s)", total, sentHash, len(echoed), got)
	}
}

// TestUnpublishedPort checks the error code a refused connection reports.
func TestUnpublishedPort(t *testing.T) {
	_, client := labNodes(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	_, err := client.Dial(ctx, env("LATCHET_ECHO_TARGET", "rustecho"), 9999)
	var failure *latchet.Error
	if !errors.As(err, &failure) {
		t.Fatalf("expected *Error, got %v", err)
	}
	if failure.Code != "port_not_published" {
		t.Fatalf("expected port_not_published, got %q (%s)", failure.Code, failure.Message)
	}
}

// TestDialPeers reaches the Rust, Python, Node and CLI nodes the scenario
// started. LATCHET_PEERS is a semicolon separated list of name:port entries.
func TestDialPeers(t *testing.T) {
	_, client := labNodes(t)
	list := os.Getenv("LATCHET_PEERS")
	if list == "" {
		t.Skip("LATCHET_PEERS is not set")
	}
	data := payload(256 * 1024)
	sent := sha256.Sum256(data)
	for _, entry := range strings.Split(list, ";") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		host, portText, found := strings.Cut(entry, ":")
		if !found {
			t.Fatalf("the peer list entry %q is not name:port", entry)
		}
		port, err := strconv.ParseUint(portText, 10, 16)
		if err != nil || port == 0 {
			t.Fatalf("the peer list entry %q does not carry a port", entry)
		}
		t.Run(host, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
			defer cancel()
			conn, err := client.Dial(ctx, host, uint16(port))
			if err != nil {
				t.Fatalf("dial %s: %v", entry, err)
			}
			defer conn.Close()
			if _, err := conn.Write(data); err != nil {
				t.Fatalf("write to %s: %v", host, err)
			}
			if halfCloser, ok := conn.(interface{ CloseWrite() error }); ok {
				if err := halfCloser.CloseWrite(); err != nil {
					t.Fatalf("half close to %s: %v", host, err)
				}
			}
			echoed, err := readAll(conn, time.Minute)
			if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
				t.Fatalf("read from %s: %v", host, err)
			}
			echoedHash := sha256.Sum256(echoed)
			if len(echoed) != len(data) || !bytes.Equal(sent[:], echoedHash[:]) {
				t.Fatalf("%s echoed %d bytes instead of %d", host, len(echoed), len(data))
			}
		})
	}
}

// TestDialViaWithoutRoute asks for a route this node does not have; the SDK
// refuses locally with a protocol error code instead of dialling the address.
func TestDialViaWithoutRoute(t *testing.T) {
	server, client := labNodes(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	conn, err := client.DialVia(ctx, labName(t, server), "10.20.0.5", 5432)
	if conn != nil {
		conn.Close()
		t.Fatal("a dial through a node without routes succeeded")
	}
	var failure *latchet.Error
	if !errors.As(err, &failure) {
		t.Fatalf("expected *Error, got %T (%v)", err, err)
	}
	if failure.Code == "" || failure.Hint == "" {
		t.Fatalf("the failure carries no code or hint: %+v", failure)
	}
}

// TestContextCancellation cancels a dial and expects the context error.
func TestContextCancellation(t *testing.T) {
	_, client := labNodes(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := client.Dial(ctx, env("LATCHET_ECHO_TARGET", "rustecho"), uint16(envInt("LATCHET_ECHO_PORT", 9100))); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled, got %v", err)
	}
}

// TestListenerServesHTTP uses the listener with net/http and dials it through
// another node.
func TestListenerServesHTTP(t *testing.T) {
	server, client := labNodes(t)
	port := uint16(envInt("LATCHET_HTTP_PORT", 9211))
	listener, err := server.Listen(port)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	serveErr := make(chan error, 1)
	go func() {
		serveErr <- http.Serve(listener, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			writer.Header().Set("Content-Type", "text/plain")
			fmt.Fprintf(writer, "path=%s method=%s", request.URL.Path, request.Method)
		}))
	}()

	name, err := server.Name()
	if err != nil {
		t.Fatalf("name: %v", err)
	}
	address := "http://" + name + ":" + strconv.Itoa(int(port)) + "/hello"
	// The port was published moments ago, so the first requests can still be
	// refused while the network map propagates; retry those only.
	var response *http.Response
	deadline := time.Now().Add(20 * time.Second)
	for {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
		if err != nil {
			cancel()
			t.Fatalf("request: %v", err)
		}
		response, err = latchethttp.Client(client).Do(request)
		cancel()
		if err == nil {
			break
		}
		var failure *latchet.Error
		if !errors.As(err, &failure) || failure.Code != "port_not_published" || time.Now().After(deadline) {
			t.Fatalf("GET %s: %v", address, err)
		}
		time.Sleep(300 * time.Millisecond)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("reading the body: %v", err)
	}
	if response.StatusCode != http.StatusOK || string(body) != "path=/hello method=GET" {
		t.Fatalf("unexpected response %d %q", response.StatusCode, body)
	}
	if err := listener.Close(); err != nil {
		t.Fatalf("closing the listener: %v", err)
	}
	<-serveErr
}

// TestListenerRoundTrip checks the listener and the peer identity.
func TestListenerRoundTrip(t *testing.T) {
	server, client := labNodes(t)
	port := uint16(envInt("LATCHET_LISTENER_PORT", 9214))
	listener, err := server.Listen(port)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		data, _ := io.ReadAll(conn)
		_, _ = conn.Write(data)
		if closer, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = closer.CloseWrite()
		}
	}()

	name := labName(t, server)
	conn := dialWithRetry(t, client, name, port)
	defer conn.Close()
	latchetConn, ok := conn.(*latchet.Conn)
	if !ok {
		t.Fatalf("expected *latchet.Conn, got %T", conn)
	}
	if latchetConn.Peer().Name != name {
		t.Fatalf("expected the peer name %q, got %+v", name, latchetConn.Peer())
	}
	if _, err := conn.Write([]byte("listener")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if closer, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = closer.CloseWrite()
	}
	echoed, err := readAll(conn, time.Minute)
	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read: %v", err)
	}
	if string(echoed) != "listener" {
		t.Fatalf("unexpected echo %q", echoed)
	}
}

// TestExposeAndWhois publishes a local service and resolves the peer behind it.
func TestExposeAndWhois(t *testing.T) {
	server, client := labNodes(t)
	port := uint16(envInt("LATCHET_EXPOSE_PORT", 9212))
	local, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("local listener: %v", err)
	}
	defer local.Close()
	peers := make(chan [2]string, 1)
	go func() {
		// The node probes a published service from itself to keep its map
		// entry honest; that probe connects from a loopback address and must
		// not be mistaken for the forwarded client. The client connection
		// arrives from its IPv6 address and is the one to report.
		for {
			conn, err := local.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				// The health probe connects and closes without sending a byte;
				// the forwarded client writes its request before it waits for
				// whois, so the first byte tells them apart without waiting for
				// the client to half-close.
				first := make([]byte, 1)
				if n, _ := conn.Read(first); n == 0 {
					return
				}
				select {
				case peers <- [2]string{conn.RemoteAddr().String(), conn.LocalAddr().String()}:
				default:
				}
				_, _ = conn.Write(first[:1])
				if _, err := io.Copy(conn, conn); err != nil {
					return
				}
			}(conn)
		}
	}()
	if err := server.Expose(port, local.Addr().String()); err != nil {
		t.Fatalf("expose: %v", err)
	}
	name := labName(t, server)
	conn := dialWithRetry(t, client, name, port)
	defer conn.Close()
	if _, err := conn.Write([]byte("whois")); err != nil {
		t.Fatalf("write: %v", err)
	}
	// Ask whois while the connection is still open: the node forgets the local
	// address when the exposed connection ends, which is the documented
	// lifetime of the answer.
	var ends [2]string
	select {
	case ends = <-peers:
	case <-time.After(time.Minute):
		t.Fatal("the local service never saw the forwarded connection")
	}
	peer := whoisWithRetry(t, server, ends[0])
	if name := labName(t, client); peer.Name != name {
		t.Fatalf("expected %q, got %+v", name, peer)
	}
	if on, err := server.WhoisOn(ends[0], ends[1]); err != nil || on.Name != peer.Name {
		t.Fatalf("whois with both addresses: %+v, %v", on, err)
	}
	if on, err := server.WhoisOn(ends[0], "127.0.0.1:1"); err == nil {
		t.Fatalf("whois for another connection answered %+v", on)
	}
	clientStatus, err := client.Status()
	if err != nil {
		t.Fatalf("client status: %v", err)
	}
	if peer.IP6 == "" || peer.IP6 != clientStatus.IP6 {
		t.Fatalf("whois ip6 %q, the peer reports %q", peer.IP6, clientStatus.IP6)
	}
	if closer, ok := conn.(interface{ CloseWrite() error }); ok {
		_ = closer.CloseWrite()
	}
	echoed, err := readAll(conn, time.Minute)
	if err != nil && !errors.Is(err, os.ErrDeadlineExceeded) {
		t.Fatalf("read: %v", err)
	}
	if string(echoed) != "whois" {
		t.Fatalf("unexpected echo %q", echoed)
	}
}

// TestForward reaches a member through a local port.
func TestForward(t *testing.T) {
	server, client := labNodes(t)
	overlayPort := uint16(envInt("LATCHET_FORWARD_TARGET_PORT", 9213))
	listener, err := server.Listen(overlayPort)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				data, _ := io.ReadAll(conn)
				_, _ = conn.Write(data)
				if closer, ok := conn.(interface{ CloseWrite() error }); ok {
					_ = closer.CloseWrite()
				}
			}(conn)
		}
	}()

	localPort := envInt("LATCHET_FORWARD_LOCAL_PORT", 15432)
	if err := client.Forward(uint16(localPort), labName(t, server), overlayPort); err != nil {
		t.Fatalf("forward: %v", err)
	}
	// The forward dials its destination per connection, so a connection that
	// arrives before the network map published the port is refused; retrying is
	// what a person would do and keeps the test about the forward, not about map
	// propagation latency.
	deadline := time.Now().Add(30 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		conn, err := net.DialTimeout("tcp", "127.0.0.1:"+strconv.Itoa(localPort), time.Second)
		if err != nil {
			last = err
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if _, err := conn.Write([]byte("forward")); err != nil {
			conn.Close()
			last = err
			time.Sleep(100 * time.Millisecond)
			continue
		}
		if closer, ok := conn.(interface{ CloseWrite() error }); ok {
			_ = closer.CloseWrite()
		}
		echoed, err := readAll(conn, 5*time.Second)
		conn.Close()
		last = err
		if err == nil && string(echoed) == "forward" {
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("through the forwarded port: %v", last)
}

// TestLeakCycles opens and closes connections repeatedly and checks that the
// process descriptor count and resident memory stay flat.
func TestLeakCycles(t *testing.T) {
	_, client := labNodes(t)
	target := env("LATCHET_ECHO_TARGET", "rustecho")
	port := uint16(envInt("LATCHET_ECHO_PORT", 9100))
	cycles := envInt("LATCHET_LEAK_CYCLES", 1000)

	measure := func() (int, int) {
		runtime.GC()
		descriptors := countDescriptors(t)
		return descriptors, residentKilobytes(t)
	}
	beforeDescriptors, beforeMemory := measure()
	started := time.Now()
	for cycle := 0; cycle < cycles; cycle++ {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		conn, err := client.Dial(ctx, target, port)
		if err != nil {
			cancel()
			t.Fatalf("dial %d: %v", cycle, err)
		}
		if _, err := conn.Write([]byte{byte(cycle)}); err != nil {
			cancel()
			conn.Close()
			t.Fatalf("write %d: %v", cycle, err)
		}
		one := make([]byte, 1)
		if _, err := io.ReadFull(conn, one); err != nil {
			cancel()
			conn.Close()
			t.Fatalf("read %d: %v", cycle, err)
		}
		conn.Close()
		cancel()
		if cycle%200 == 0 {
			time.Sleep(20 * time.Millisecond)
		}
	}
	time.Sleep(500 * time.Millisecond)
	afterDescriptors, afterMemory := measure()
	report := map[string]any{
		"event":         "leak-check",
		"cycles":        cycles,
		"fds_before":    beforeDescriptors,
		"fds_after":     afterDescriptors,
		"rss_kb_before": beforeMemory,
		"rss_kb_after":  afterMemory,
		"elapsed_ms":    time.Since(started).Milliseconds(),
	}
	encoded, _ := json.Marshal(report)
	fmt.Println(string(encoded))
	t.Logf("%s", encoded)
	if growth := afterDescriptors - beforeDescriptors; growth > 16 {
		t.Fatalf("descriptor leak: %d before, %d after", beforeDescriptors, afterDescriptors)
	}
	if growth := afterMemory - beforeMemory; growth > 64*1024 {
		t.Fatalf("memory leak: %d KiB before, %d KiB after", beforeMemory, afterMemory)
	}
}

// dialUDPWithRetry opens a UDP association to a port that was published moments
// ago. Publishing updates the network map asynchronously, so a dial can be
// refused with port_not_published until this node has the new map.
func dialUDPWithRetry(t *testing.T, node *latchet.Node, target string, port uint16) *latchet.UDPSocket {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	var last error
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		socket, err := node.DialUDP(ctx, target, port)
		cancel()
		if err == nil {
			return socket
		}
		last = err
		var failure *latchet.Error
		if !errors.As(err, &failure) || failure.Code != "port_not_published" {
			break
		}
		time.Sleep(300 * time.Millisecond)
	}
	t.Fatalf("dial udp %s:%d: %v", target, port, last)
	return nil
}

// requireCode fails unless the error carries the given protocol code.
func requireCode(t *testing.T, err error, code string) {
	t.Helper()
	var failure *latchet.Error
	if !errors.As(err, &failure) {
		t.Fatalf("expected *Error with code %q, got %T (%v)", code, err, err)
	}
	if failure.Code != code {
		t.Fatalf("expected %q, got %q (%s)", code, failure.Code, failure.Message)
	}
}

// TestUDPRoundTrip publishes a UDP port on one node, dials it from the other and
// checks that the datagram is echoed back. It also checks the two mistakes the
// SDK reports instead of hiding them behind UDP loss: a payload over the
// protocol limit and a reply to a peer that has no association.
func TestUDPRoundTrip(t *testing.T) {
	server, client := labNodes(t)
	port := uint16(envInt("LATCHET_UDP_PORT", 9400))
	listener, err := server.BindUDP(port)
	if err != nil {
		t.Fatalf("bind udp: %v", err)
	}
	defer listener.Close()
	if listener.Port() != port {
		t.Fatalf("bound port %d, expected %d", listener.Port(), port)
	}
	go func() {
		for {
			data, peer, err := listener.RecvFrom()
			if err != nil {
				return
			}
			if err := listener.SendTo(peer, data); err != nil {
				t.Logf("echo to %s: %v", peer.Name, err)
			}
		}
	}()

	target := env("LATCHET_UDP_TARGET", labName(t, server))
	socket := dialUDPWithRetry(t, client, target, port)
	defer socket.Close()

	payloadBytes := payload(512)
	if err := socket.Send(payloadBytes); err != nil {
		t.Fatalf("send: %v", err)
	}
	if err := socket.SetReadDeadline(time.Now().Add(20 * time.Second)); err != nil {
		t.Fatalf("read deadline: %v", err)
	}
	reply, err := socket.Recv()
	if err != nil {
		t.Fatalf("recv: %v", err)
	}
	if !bytes.Equal(reply, payloadBytes) {
		t.Fatalf("echo mismatch: sent %d bytes, got %d bytes", len(payloadBytes), len(reply))
	}

	// A payload over the protocol limit is refused before anything is sent.
	requireCode(t, socket.Send(make([]byte, latchet.MaxUDPPayload+1)), "frame_too_large")
	requireCode(t, listener.SendTo(latchet.Peer{Key: "00"}, make([]byte, latchet.MaxUDPPayload+1)), "frame_too_large")

	// A reply needs a peer that has written to this port.
	absent := latchet.Peer{Key: strings.Repeat("6f2a", 16)}
	requireCode(t, listener.SendTo(absent, []byte("ping")), "not_found")

	// An unpublished port is refused with the code the other SDKs report.
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	_, err = client.DialUDP(ctx, target, 9999)
	requireCode(t, err, "port_not_published")
}

// TestPowerModeSilent checks silent mode transitions: paused control state,
// immediate peer_paused rejection on peers, prompt recovery to foreground, and
// resumed data transfer.
func TestPowerModeSilent(t *testing.T) {
	_, client := labNodes(t)
	ctxUp, cancelUp := context.WithTimeout(context.Background(), 90*time.Second)
	silentNode, err := latchet.Up(ctxUp, latchet.Options{Name: "gosilent", Ephemeral: true, Timeout: 90 * time.Second})
	cancelUp()
	if err != nil {
		t.Fatalf("up silent node: %v", err)
	}
	defer silentNode.Close()

	const port uint16 = 9488
	listener, err := silentNode.Listen(port)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				data, _ := io.ReadAll(c)
				_, _ = c.Write(data)
				if closer, ok := c.(interface{ CloseWrite() error }); ok {
					_ = closer.CloseWrite()
				}
			}(conn)
		}
	}()

	silentName := labName(t, silentNode)
	initialStatus, err := silentNode.Status()
	if err != nil {
		t.Fatalf("initial status: %v", err)
	}
	silentID := initialStatus.NodeID
	visibleDeadline := time.Now().Add(10 * time.Second)
	for {
		peers, err := client.Peers()
		if err != nil {
			t.Fatalf("peers before dial: %v", err)
		}
		var visible bool
		for _, peer := range peers {
			if peer.Key == silentID {
				visible = true
				break
			}
		}
		if visible {
			break
		}
		if time.Now().After(visibleDeadline) {
			t.Fatalf("client never saw %s in peers list", silentName)
		}
		time.Sleep(50 * time.Millisecond)
	}
	beforeConn := dialWithRetry(t, client, silentName, port)
	if _, err := beforeConn.Write([]byte("before")); err != nil {
		beforeConn.Close()
		t.Fatalf("write before: %v", err)
	}
	if closer, ok := beforeConn.(interface{ CloseWrite() error }); ok {
		_ = closer.CloseWrite()
	}
	echoed, err := readAll(beforeConn, 15*time.Second)
	beforeConn.Close()
	if err != nil || string(echoed) != "before" {
		t.Fatalf("echo before silent failed: %q err=%v", echoed, err)
	}

	if err := silentNode.SetPowerMode(latchet.PowerSilent); err != nil {
		t.Fatalf("set silent: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		status, err := silentNode.Status()
		if err != nil {
			t.Fatalf("status paused: %v", err)
		}
		if status.State == "paused" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("node stayed in %q instead of paused", status.State)
		}
		time.Sleep(50 * time.Millisecond)
	}
	for {
		peers, err := client.Peers()
		if err != nil {
			t.Fatalf("peers: %v", err)
		}
		var matched bool
		for _, peer := range peers {
			if peer.Key == silentID && peer.Paused {
				matched = true
				break
			}
		}
		if matched {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("peer never observed paused flag for %s", silentName)
		}
		time.Sleep(50 * time.Millisecond)
	}

	dialStart := time.Now()
	dialCtx, cancelDial := context.WithTimeout(context.Background(), 15*time.Second)
	_, dialErr := client.Dial(dialCtx, silentName, port)
	cancelDial()
	dialElapsed := time.Since(dialStart)
	requireCode(t, dialErr, "peer_paused")
	if dialElapsed >= 2*time.Second {
		t.Fatalf("dial to paused peer took %v, expected immediate failure", dialElapsed)
	}

	resumeStart := time.Now()
	if err := silentNode.SetPowerMode(latchet.PowerForeground); err != nil {
		t.Fatalf("set foreground: %v", err)
	}
	resumeDeadline := resumeStart.Add(2 * time.Second)
	for {
		status, err := silentNode.Status()
		if err != nil {
			t.Fatalf("status resumed: %v", err)
		}
		if status.State == "registered" {
			break
		}
		if time.Now().After(resumeDeadline) {
			t.Fatalf("silent node did not return to registered within 2s (state=%q)", status.State)
		}
		time.Sleep(50 * time.Millisecond)
	}
	onlineDeadline := time.Now().Add(5 * time.Second)
	for {
		peers, err := client.Peers()
		if err != nil {
			t.Fatalf("peers after resume: %v", err)
		}
		var ready bool
		for _, peer := range peers {
			if peer.Key == silentID && peer.Online && !peer.Paused {
				ready = true
				break
			}
		}
		if ready {
			break
		}
		if time.Now().After(onlineDeadline) {
			t.Fatalf("peer never observed %s back online", silentName)
		}
		time.Sleep(50 * time.Millisecond)
	}

	afterConn := dialWithRetry(t, client, silentName, port)
	if _, err := afterConn.Write([]byte("resumed")); err != nil {
		afterConn.Close()
		t.Fatalf("write resumed: %v", err)
	}
	if closer, ok := afterConn.(interface{ CloseWrite() error }); ok {
		_ = closer.CloseWrite()
	}
	afterEchoed, err := readAll(afterConn, 15*time.Second)
	afterConn.Close()
	if err != nil || string(afterEchoed) != "resumed" {
		t.Fatalf("echo after silent failed: %q err=%v", afterEchoed, err)
	}
}

// TestUDPPeers reaches the UDP echo servers the scenario started. LATCHET_UDP_PEERS
// is a semicolon separated list of name:port entries.
func TestUDPPeers(t *testing.T) {
	_, client := labNodes(t)
	list := os.Getenv("LATCHET_UDP_PEERS")
	if list == "" {
		t.Skip("LATCHET_UDP_PEERS is not set")
	}
	payloadBytes := payload(256)
	for _, entry := range strings.Split(list, ";") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		parts := strings.Split(entry, ":")
		if len(parts) != 2 {
			t.Fatalf("LATCHET_UDP_PEERS entry %q is not name:port", entry)
		}
		port, err := strconv.Atoi(parts[1])
		if err != nil || port <= 0 || port > 65535 {
			t.Fatalf("LATCHET_UDP_PEERS entry %q has no usable port", entry)
		}
		name := parts[0]
		t.Run(name, func(t *testing.T) {
			socket := dialUDPWithRetry(t, client, name, uint16(port))
			defer socket.Close()
			if err := socket.Send(payloadBytes); err != nil {
				t.Fatalf("send: %v", err)
			}
			if err := socket.SetReadDeadline(time.Now().Add(30 * time.Second)); err != nil {
				t.Fatalf("read deadline: %v", err)
			}
			reply, err := socket.Recv()
			if err != nil {
				t.Fatalf("recv: %v", err)
			}
			if !bytes.Equal(reply, payloadBytes) {
				t.Fatalf("echo from %s mismatched: got %d bytes", name, len(reply))
			}
		})
	}
}

func countDescriptors(t *testing.T) int {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Skipf("the descriptor count needs /proc: %v", err)
	}
	return len(entries)
}

func residentKilobytes(t *testing.T) int {
	t.Helper()
	data, err := os.ReadFile("/proc/self/statm")
	if err != nil {
		t.Skipf("resident memory needs /proc: %v", err)
	}
	fields := strings.Fields(string(data))
	if len(fields) < 2 {
		t.Skipf("unexpected /proc/self/statm content")
	}
	pages, err := strconv.Atoi(fields[1])
	if err != nil {
		t.Skipf("unexpected /proc/self/statm content")
	}
	return pages * os.Getpagesize() / 1024
}

// Closing a Listener while an un-accepted connection is queued used to drop
// the queued stream on a CGO thread without a Tokio runtime and panic.
func TestListenerCloseWithQueuedConnectionNoPanic(t *testing.T) {
	server, client := labNodes(t)
	listener, err := server.Listen(8220)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	serverName := labName(t, server)
	conn := dialWithRetry(t, client, serverName, 8220)
	defer conn.Close()
	// Give the server accept loop time to enqueue the stream without Accept().
	time.Sleep(300 * time.Millisecond)
	if err := listener.Close(); err != nil {
		t.Fatalf("listener.Close with queued connection failed: %v", err)
	}
}

// WaitClosed returns promptly after CloseWrite on both ends and does not block
// reading the peer's reply.
func TestWaitClosedAfterCloseWrite(t *testing.T) {
	server, client := labNodes(t)
	listener, err := server.Listen(8221)
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer listener.Close()

	done := make(chan error, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			done <- err
			return
		}
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
		req, err := io.ReadAll(conn)
		if err != nil {
			done <- err
			return
		}
		if string(req) != "ping" {
			done <- fmt.Errorf("unexpected request %q", req)
			return
		}
		if _, err := conn.Write([]byte("pong")); err != nil {
			done <- err
			return
		}
		lconn := conn.(*latchet.Conn)
		if err := lconn.CloseWrite(); err != nil {
			done <- err
			return
		}
		done <- lconn.WaitClosed()
	}()

	rawConn := dialWithRetry(t, client, labName(t, server), 8221)
	defer rawConn.Close()
	conn := rawConn.(*latchet.Conn)
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatalf("write: %v", err)
	}
	if err := conn.CloseWrite(); err != nil {
		t.Fatalf("CloseWrite: %v", err)
	}
	if err := conn.WaitClosed(); err != nil {
		t.Fatalf("WaitClosed: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(10 * time.Second))
	reply, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read reply: %v", err)
	}
	if string(reply) != "pong" {
		t.Fatalf("expected pong, got %q", reply)
	}
	if err := <-done; err != nil {
		t.Fatalf("server failed: %v", err)
	}
}

// Joining two nodes with the same requested name in an unlocked network
// assigns a -2 suffix to the second node and exposes it on Name().
func TestDuplicateNameAssignsSuffix(t *testing.T) {
	if os.Getenv("LATCHET_LAB") == "" {
		t.Skip("set LATCHET_LAB=1 inside the lab to run the network tests")
	}
	base := fmt.Sprintf("godup-%d", time.Now().UnixNano()%1_000_000)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	first, err := latchet.Up(ctx, latchet.Options{Name: base, Ephemeral: true})
	if err != nil {
		t.Fatalf("first up: %v", err)
	}
	defer first.Close()
	second, err := latchet.Up(ctx, latchet.Options{Name: base, Ephemeral: true})
	if err != nil {
		t.Fatalf("second up: %v", err)
	}
	defer second.Close()
	if got := labName(t, first); got != base {
		t.Fatalf("expected first name %q, got %q", base, got)
	}
	if got := labName(t, second); got != base+"-2" {
		t.Fatalf("expected second name %q, got %q", base+"-2", got)
	}
}

// TestEventsReceiveLiveAndDrainStoppedOnClose verifies that a live node's
// Events channel receives events, delivers control:stopped on Close(), and
// closes cleanly without dropping buffered events.
func TestEventsReceiveLiveAndDrainStoppedOnClose(t *testing.T) {
	if os.Getenv("LATCHET_LAB") == "" {
		t.Skip("set LATCHET_LAB=1 inside the lab to run the network tests")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	node, err := latchet.Up(ctx, latchet.Options{Name: "goevents", Ephemeral: true})
	if err != nil {
		t.Fatalf("up: %v", err)
	}
	evCtx, evCancel := context.WithCancel(context.Background())
	defer evCancel()
	ch, err := node.Events(evCtx)
	if err != nil {
		_ = node.Close()
		t.Fatalf("events: %v", err)
	}
	if err := node.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	var sawStopped bool
	timeout := time.After(5 * time.Second)
	for {
		select {
		case ev, ok := <-ch:
			if !ok {
				if !sawStopped {
					t.Fatal("expected control:stopped event before channel closed")
				}
				return
			}
			if ev.Kind == "control" && ev.State == "stopped" {
				sawStopped = true
			}
		case <-timeout:
			t.Fatal("timed out waiting for Events channel to close after node.Close()")
		}
	}
}

// TestRoutesAndDialUDPViaLive checks Routes() and, when LATCHET_ROUTE_UDP is
// set to "router:target:port", sends a real routed UDP echo payload through
// DialUDPVia.
func TestRoutesAndDialUDPViaLive(t *testing.T) {
	_, client := labNodes(t)
	routes, err := client.Routes()
	if err != nil {
		t.Fatalf("routes: %v", err)
	}
	spec := os.Getenv("LATCHET_ROUTE_UDP")
	if spec == "" {
		t.Logf("observed %d route(s); set LATCHET_ROUTE_UDP=router:target:port to test routed UDP echo", len(routes))
		return
	}
	parts := strings.Split(spec, ":")
	if len(parts) != 3 {
		t.Fatalf("LATCHET_ROUTE_UDP %q must be router:target:port", spec)
	}
	port, err := strconv.Atoi(parts[2])
	if err != nil || port <= 0 || port > 65535 {
		t.Fatalf("invalid port in LATCHET_ROUTE_UDP %q", spec)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	sock, err := client.DialUDPVia(ctx, parts[0], parts[1], uint16(port))
	if err != nil {
		t.Fatalf("DialUDPVia: %v", err)
	}
	defer sock.Close()
	msg := []byte("go-routed-udp-echo")
	if err := sock.Send(msg); err != nil {
		t.Fatalf("send: %v", err)
	}
	if err := sock.SetReadDeadline(time.Now().Add(10 * time.Second)); err != nil {
		t.Fatalf("deadline: %v", err)
	}
	reply, err := sock.Recv()
	if err != nil {
		t.Fatalf("recv: %v", err)
	}
	if !bytes.Equal(reply, msg) {
		t.Fatalf("routed UDP echo mismatch: got %q, want %q", reply, msg)
	}
}

// TestPeerServicesAndPingLive verifies PeerStatus.Services and Node.Ping against a live peer.
func TestPeerServicesAndPingLive(t *testing.T) {
	_, client := labNodes(t)
	target := env("LATCHET_ECHO_TARGET", "rustecho")
	port := uint16(envInt("LATCHET_ECHO_PORT", 9100))

	status, err := client.Status()
	if err != nil {
		t.Fatalf("status: %v", err)
	}
	var found bool
	for _, peer := range status.Peers {
		if peer.Name != target {
			continue
		}
		for _, svc := range peer.Services {
			if svc.Proto == "tcp" && svc.Port == port {
				found = true
				break
			}
		}
	}
	if !found {
		t.Fatalf("expected peer %q to list tcp:%d in status.Peers[].Services", target, port)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := client.Ping(ctx, target); err != nil {
		t.Fatalf("ping %q: %v", target, err)
	}
	err = client.Ping(ctx, "does-not-exist")
	var failure *latchet.Error
	if !errors.As(err, &failure) || failure.Code != "not_found" {
		t.Fatalf("expected not_found for unknown peer ping, got %v", err)
	}
}
