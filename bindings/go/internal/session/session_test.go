package session

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"maps"
	"net"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/quic-go/quic-go"

	"latchet.dev/latchet/internal/identity"
	"latchet.dev/latchet/internal/wire"
)

// directory stands in for the path layer: every node has a loopback socket,
// and its address names the node.
type directory struct {
	mu    sync.Mutex
	nodes map[wire.NodeID]net.Addr
}

type loopback struct {
	*directory
	socket *net.UDPConn
}

func (l *loopback) PacketConn() net.PacketConn    { return l.socket }
func (l *loopback) Update(*wire.Netmap)           {}
func (l *loopback) Opened(wire.NodeID) (_ func()) { return func() {} }

func (l *loopback) Addr(peer wire.NodeID) net.Addr {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.nodes[peer]
}

func (l *loopback) PeerOf(addr net.Addr) (wire.NodeID, bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	for key, at := range l.nodes {
		if at.String() == addr.String() {
			return key, true
		}
	}
	return wire.NodeID{}, false
}

// access is what one node's map says about one peer.
type access struct {
	in, out []string
	paused  bool
}

type member struct {
	*Session
	t       *testing.T
	id      *identity.Identity
	path    *loopback
	raw     *quic.Transport
	version int
	peers   map[wire.NodeID]access
	routes  []any

	mu     sync.Mutex
	events []Event
}

type fabric struct {
	directory
	t *testing.T
}

func newFabric(t *testing.T) *fabric {
	before := runtime.NumGoroutine()
	// Registered first, so it runs after every node of the test is closed.
	t.Cleanup(func() {
		deadline := time.Now().Add(5 * time.Second)
		for runtime.NumGoroutine() > before {
			if time.Now().After(deadline) {
				stacks := make([]byte, 1<<20)
				t.Errorf("%d goroutines remain of %d:\n%s", runtime.NumGoroutine(), before, stacks[:runtime.Stack(stacks, true)])
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	})
	return &fabric{directory{nodes: map[wire.NodeID]net.Addr{}}, t}
}

// node makes an identity with an address, without running anything on it.
func (f *fabric) node() *member {
	_, key, _ := ed25519.GenerateKey(rand.Reader)
	id, err := identity.New(key)
	if err != nil {
		f.t.Fatal(err)
	}
	socket, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		f.t.Fatal(err)
	}
	f.t.Cleanup(func() { socket.Close() })
	f.mu.Lock()
	f.nodes[id.ID] = socket.LocalAddr()
	f.mu.Unlock()
	return &member{t: f.t, id: id, path: &loopback{&f.directory, socket}, peers: map[wire.NodeID]access{}}
}

func (m *member) start() *member {
	m.Session = New(m.id, func(event Event) {
		m.mu.Lock()
		m.events = append(m.events, event)
		m.mu.Unlock()
	})
	if err := m.Session.Start(m.path, m.netmap()); err != nil {
		m.t.Fatal(err)
	}
	// The wait for a first map update is not what these tests are about.
	m.started = m.started.Add(-firstDialWindow)
	m.t.Cleanup(func() { m.Shutdown(time.Second) })
	return m
}

func (m *member) netmap() *wire.Netmap {
	m.t.Helper()
	m.version++
	network := wire.NetworkID{1, 2, 3}
	encode := wire.EncodeBase64
	peers := []any{}
	// A valid map lists the peers by name, which starts with the key here.
	keys := slices.SortedFunc(maps.Keys(m.peers), wire.NodeID.Compare)
	for _, key := range keys {
		access := m.peers[key]
		name := "n" + key.String()[:8]
		in, out := access.in, access.out
		if in == nil {
			in = []string{}
		}
		if out == nil {
			out = []string{}
		}
		peer := map[string]any{"key": key.String(), "name": name, "ip6": wire.NodeIP6(network, key).String(), "tags": []any{},
			"online": true, "home_relay": nil, "endpoints": []any{}, "services": []any{}, "allow_in": in, "allow_out": out}
		if access.paused {
			peer["paused"] = true
		}
		peers = append(peers, peer)
	}
	self := map[string]any{"key": m.id.ID.String(), "name": "me", "ip6": wire.NodeIP6(network, m.id.ID).String(), "tags": []any{}, "expires_at": nil}
	if m.routes != nil {
		self["routes_out"] = m.routes
	}
	ticket, _ := json.Marshal(map[string]any{"node": m.id.ID.String(), "net": network.String(), "exp": 2_000_000_000})
	document, _ := json.Marshal(map[string]any{"event": "netmap", "data": map[string]any{
		"version": m.version, "network": map[string]any{"id": network.String(), "suffix": "latchet.internal"},
		"self": self, "peers": peers, "relays": []any{}, "endpoints": []any{}, "server_time": 1_900_000_000,
		"relay_ticket": map[string]any{"payload": encode(ticket), "sig": encode(make([]byte, 64))},
	}})
	message, err := wire.DecodeMessage(document)
	if err != nil || message.Invalid {
		m.t.Fatalf("the map of the test is not valid: %v\n%s", err, document)
	}
	return message.Event.(*wire.Netmap)
}

// allow changes what this node's map says about a peer.
func (m *member) allow(peer *member, a access) {
	m.t.Helper()
	m.peers[peer.id.ID] = a
	if m.Session != nil {
		m.Apply(m.netmap())
	}
}

func (m *member) recorded(result Result) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, event := range m.events {
		if event.Inbound && event.Result == result {
			return true
		}
	}
	return false
}

// echo publishes a TCP port that returns what it gets.
func (m *member) echo(port uint16) *TCPListener {
	m.t.Helper()
	listener, err := m.ListenTCP(port, nil)
	if err != nil {
		m.t.Fatal(err)
	}
	go func() {
		for {
			in, err := listener.Accept(nil)
			if err != nil {
				return
			}
			go func() {
				_, _ = io.Copy(in.Stream, in.Stream)
				_ = in.Stream.CloseWrite()
			}()
		}
	}()
	return listener
}

// pair is a service and a client that both maps let reach every port.
func pair(t *testing.T) (service, client *member) {
	f := newFabric(t)
	service, client = f.node(), f.node()
	service.allow(client, access{in: []string{"tcp:80", "udp:53"}})
	client.allow(service, access{out: []string{"*"}})
	return service.start(), client.start()
}

func expect(t *testing.T, err *wire.Error, code string) {
	t.Helper()
	if err == nil || err.Code != code {
		t.Fatalf("got %v, want %s", err, code)
	}
}

func exchange(t *testing.T, stream *Stream, payload []byte) {
	t.Helper()
	_ = stream.SetDeadline(time.Now().Add(10 * time.Second))
	go func() { _, _ = stream.Write(payload) }()
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(stream, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatal("the echo differs")
	}
}

func TestStreamCarriesBothDirectionsAndItsEnd(t *testing.T) {
	service, client := pair(t)
	service.echo(80)
	stream, failed := client.DialTCP(context.Background(), service.id.ID, 80, true)
	if failed != nil {
		t.Fatal(failed)
	}
	payload := make([]byte, 3<<20)
	_, _ = rand.Read(payload)
	exchange(t, stream, payload)
	if err := stream.CloseWrite(); err != nil {
		t.Fatal(err)
	}
	if n, err := stream.Read(make([]byte, 1)); n != 0 || err != io.EOF {
		t.Fatalf("after the end: %d, %v", n, err)
	}
	if err := stream.WaitClosed(5 * time.Second); err != nil {
		t.Fatal(err)
	}
	if _, err := stream.Write([]byte("x")); err != net.ErrClosed {
		t.Fatalf("a write after the end: %v", err)
	}
}

// Callers written for TCP give up on any error, so the last bytes must not
// come together with the end.
func TestLastBytesComeBeforeTheEnd(t *testing.T) {
	service, client := pair(t)
	listener, failed := service.ListenTCP(80, nil)
	if failed != nil {
		t.Fatal(failed)
	}
	go func() {
		for {
			in, err := listener.Accept(nil)
			if err != nil {
				return
			}
			_, _ = in.Stream.Write([]byte("hello"))
			_ = in.Stream.Close()
		}
	}()
	for range 20 {
		stream, failed := client.DialTCP(context.Background(), service.id.ID, 80, true)
		if failed != nil {
			t.Fatal(failed)
		}
		time.Sleep(20 * time.Millisecond)
		buffer := make([]byte, 64)
		if n, err := stream.Read(buffer); string(buffer[:n]) != "hello" || err != nil {
			t.Fatalf("the data: %q, %v", buffer[:n], err)
		}
		if n, err := stream.Read(buffer); n != 0 || err != io.EOF {
			t.Fatalf("the end: %d, %v", n, err)
		}
		_ = stream.Close()
	}
}

// The peer decides, whatever the dialler's own map says, and what it answers
// must not tell a peer without access which ports exist.
func TestInboundChecks(t *testing.T) {
	service, client := pair(t)
	service.echo(80)
	service.echo(81)
	dial := func(port uint16) *wire.Error {
		stream, err := client.DialTCP(context.Background(), service.id.ID, port, true)
		if stream != nil {
			stream.Close()
		}
		return err
	}
	if err := dial(80); err != nil {
		t.Fatal(err)
	}
	expect(t, dial(81), wire.CodePolicyDenied)
	expect(t, dial(82), wire.CodePolicyDenied)
	service.allow(client, access{in: []string{"tcp:80-90"}})
	expect(t, dial(82), wire.CodePortNotPublished)
	if !service.recorded(Denied) || !service.recorded(NotPublished) || !service.recorded(Allowed) {
		t.Fatal("a decision was not recorded")
	}
	service.allow(client, access{in: []string{"*"}, paused: true})
	if err := dial(80); err == nil {
		t.Fatal("a paused peer got in")
	}
	_, err := client.DialUDP(context.Background(), service.id.ID, 53)
	if err == nil {
		t.Fatal("a paused peer got in over UDP")
	}
}

func TestDiallerChecksItsOwnMapFirst(t *testing.T) {
	service, client := pair(t)
	service.echo(80)
	client.allow(service, access{out: []string{"tcp:81"}})
	_, err := client.DialTCP(context.Background(), service.id.ID, 80, true)
	expect(t, err, wire.CodePolicyDenied)
	if _, _, connected := client.Peer(service.id.ID); connected {
		t.Fatal("a dial the map does not allow reached the peer")
	}
}

// A policy change ends open streams and associations on the service's side
// even when the client's map still allows them.
func TestRevocationEndsOpenFlows(t *testing.T) {
	service, client := pair(t)
	service.echo(80)
	listener, _ := service.ListenUDP(53)
	stream, err := client.DialTCP(context.Background(), service.id.ID, 80, true)
	if err != nil {
		t.Fatal(err)
	}
	exchange(t, stream, []byte("before"))
	socket, err := client.DialUDP(context.Background(), service.id.ID, 53)
	if err != nil {
		t.Fatal(err)
	}
	in, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	service.allow(client, access{in: []string{"tcp:81"}})
	_ = stream.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := stream.Read(make([]byte, 1)); err == nil || !strings.Contains(err.Error(), wire.NewError(wire.CodePolicyDenied).Error()) {
		t.Fatalf("the stream ended with %v", err)
	}
	for _, association := range []*Association{socket, in.Association} {
		select {
		case <-association.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("an association outlived the access")
		}
	}
	_, err = client.DialTCP(context.Background(), service.id.ID, 80, true)
	expect(t, err, wire.CodePolicyDenied)
}

// A service that closes its stream as soon as a read fails must not turn a
// revocation into what looks like the end of the data.
func TestRevocationIsNotACleanEnd(t *testing.T) {
	service, client := pair(t)
	service.echo(80)
	streams := make([]*Stream, 60)
	for round := 0; round < 5; round++ {
		for i := range streams {
			stream, err := client.DialTCP(context.Background(), service.id.ID, 80, true)
			if err != nil {
				t.Fatal(err)
			}
			exchange(t, stream, []byte("before"))
			streams[i] = stream
		}
		service.allow(client, access{in: []string{"tcp:81"}})
		for _, stream := range streams {
			_ = stream.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := stream.Read(make([]byte, 1)); err == nil || !strings.Contains(err.Error(), wire.NewError(wire.CodePolicyDenied).Error()) {
				t.Fatalf("a revoked stream ended with %v", err)
			}
		}
		service.allow(client, access{in: []string{"tcp:80"}})
	}
}

// A peer that is done sending is no longer read from, so a reset has to be
// noticed another way.
func TestHalfClosedStreamReportsItsEnd(t *testing.T) {
	service, client := pair(t)
	listener, err := service.ListenTCP(80, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, revoked := range []bool{false, true} {
		stream, err := client.DialTCP(context.Background(), service.id.ID, 80, true)
		if err != nil {
			t.Fatal(err)
		}
		in, err := listener.Accept(nil)
		if err != nil {
			t.Fatal(err)
		}
		_ = stream.CloseWrite()
		if _, err := io.ReadAll(in.Stream); err != nil {
			t.Fatal(err)
		}
		broken := make(chan struct{})
		in.Stream.OnBroken(func() { close(broken) })
		wait := 300 * time.Millisecond
		if revoked {
			service.allow(client, access{})
			wait = 5 * time.Second
		} else {
			_ = in.Stream.CloseWrite()
			_, _ = io.ReadAll(stream)
		}
		select {
		case <-broken:
			if !revoked {
				t.Fatal("a stream that ended well counts as broken")
			}
		case <-time.After(wait):
			if revoked {
				t.Fatal("the revocation was not noticed")
			}
		}
	}
}

func TestPeerThatLeftTheMap(t *testing.T) {
	service, client := pair(t)
	service.echo(80)
	stream, err := client.DialTCP(context.Background(), service.id.ID, 80, true)
	if err != nil {
		t.Fatal(err)
	}
	exchange(t, stream, []byte("before"))
	delete(service.peers, client.id.ID)
	service.Apply(service.netmap())
	// The old connection stays for a moment, but carries nothing new.
	_, err = client.dialTCP(context.Background(), service.id.ID, 80, nil, false)
	if err == nil {
		t.Fatal("a removed peer opened a stream")
	}
	_ = stream.SetDeadline(time.Now().Add(5 * time.Second))
	if _, err := io.Copy(io.Discard, stream); err == nil {
		t.Fatal("the stream of a removed peer ended cleanly")
	} else if isTimeout(err) {
		t.Fatal("the stream of a removed peer stayed open")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if _, err = client.DialTCP(ctx, service.id.ID, 80, true); err == nil {
		t.Fatal("a removed peer connected again")
	}
}

// An older map must never bring back access that a newer one took away.
func TestOlderMapIsIgnored(t *testing.T) {
	service, client := pair(t)
	service.echo(80)
	older := service.netmap()
	service.allow(client, access{})
	service.Apply(older)
	_, err := client.DialTCP(context.Background(), service.id.ID, 80, true)
	expect(t, err, wire.CodePolicyDenied)
}

func TestListenerCloseWithdrawsThePort(t *testing.T) {
	service, client := pair(t)
	listener := service.echo(80)
	stream, err := client.DialTCP(context.Background(), service.id.ID, 80, true)
	if err != nil {
		t.Fatal(err)
	}
	exchange(t, stream, []byte("a"))
	if _, err := service.ListenTCP(80, nil); err == nil {
		t.Fatal("one port was published twice")
	}
	listener.Close()
	listener.Close()
	exchange(t, stream, []byte("an accepted connection goes on"))
	_, err = client.DialTCP(context.Background(), service.id.ID, 80, true)
	expect(t, err, wire.CodePortNotPublished)
}

// One request that gets no answer says nothing about a peer that answers the
// others.
func TestARequestWithoutAnAnswerKeepsTheOtherStreams(t *testing.T) {
	t.Parallel()
	service, client := pair(t)
	service.allow(client, access{in: []string{"tcp:80-81"}})
	service.echo(80)
	proceed := make(chan struct{})
	defer close(proceed)
	if _, err := service.ListenTCP(81, func(ctx context.Context) (net.Conn, error) {
		<-proceed
		return nil, io.EOF
	}); err != nil {
		t.Fatal(err)
	}
	first, err := client.DialTCP(context.Background(), service.id.ID, 80, true)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.DialTCP(context.Background(), service.id.ID, 81, true)
	expect(t, err, wire.CodeTimeout)
	exchange(t, first, []byte("still here"))
}

// A peer whose key is the larger one must get a new connection too after it
// lost the old one.
func TestAPeerThatLostItsConnectionGetsANewOne(t *testing.T) {
	service, client := pair(t)
	if service.id.ID.Compare(client.id.ID) > 0 {
		service, client = client, service
	}
	service.allow(client, access{in: []string{"tcp:80"}, out: []string{"*"}})
	client.allow(service, access{in: []string{"tcp:80"}, out: []string{"*"}})
	client.echo(80)
	service.echo(80)
	if _, err := service.DialTCP(context.Background(), client.id.ID, 80, true); err != nil {
		t.Fatal(err)
	}
	client.mu.Lock()
	delete(client.conns, service.id.ID)
	client.mu.Unlock()
	service.mu.Lock()
	service.conns[client.id.ID].since = time.Now().Add(-time.Minute)
	service.mu.Unlock()
	stream, err := client.DialTCP(context.Background(), service.id.ID, 80, true)
	if err != nil {
		t.Fatal(err)
	}
	exchange(t, stream, []byte("again"))
}

// Access that ends while the backend is being connected must not lead to a
// connection.
func TestRevocationWhileTheBackendConnects(t *testing.T) {
	service, client := pair(t)
	entered, proceed := make(chan struct{}), make(chan struct{})
	local, remote := net.Pipe()
	defer remote.Close()
	_, err := service.ListenTCP(80, func(context.Context) (net.Conn, error) {
		close(entered)
		<-proceed
		return local, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		<-entered
		service.allow(client, access{})
		close(proceed)
	}()
	_, err = client.DialTCP(context.Background(), service.id.ID, 80, true)
	expect(t, err, wire.CodePolicyDenied)
	if _, err := remote.Write([]byte("x")); err == nil {
		t.Fatal("the backend connection stayed open")
	}
}

func TestDatagramsOfEverySize(t *testing.T) {
	service, client := pair(t)
	listener, _ := service.ListenUDP(53)
	socket, err := client.DialUDP(context.Background(), service.id.ID, 53)
	if err != nil {
		t.Fatal(err)
	}
	in, err := listener.Accept()
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			data, err := in.Association.Receive(nil)
			if err != nil {
				return
			}
			_ = in.Association.Send(data)
		}
	}()
	for _, size := range []int{0, 1, socket.PayloadLimit(), socket.PayloadLimit() + 1, 9000, wire.MaxUDPPayload} {
		payload := make([]byte, size)
		_, _ = rand.Read(payload)
		answered := false
		for try := 0; try < 5 && !answered; try++ {
			if err := socket.Send(payload); err != nil {
				t.Fatal(err)
			}
			data, err := socket.Receive(time.After(2 * time.Second))
			answered = err == nil && bytes.Equal(data, payload)
		}
		if !answered {
			t.Fatalf("a datagram of %d bytes did not come back", size)
		}
	}
	expect(t, socket.Send(make([]byte, wire.MaxUDPPayload+1)), wire.CodeFrameTooLarge)
}

// Datagrams nobody read must not count against the connection for good, and a
// reply sent right before the peer ends the association must still be readable.
func TestUnreadDatagramsAndTheEnd(t *testing.T) {
	service, client := pair(t)
	listener, _ := service.ListenUDP(53)
	go func() {
		for {
			in, err := listener.Accept()
			if err != nil {
				return
			}
			for i := 0; i < 60; i++ {
				_ = in.Association.Send(make([]byte, 1100))
				time.Sleep(200 * time.Microsecond)
			}
			time.Sleep(50 * time.Millisecond)
			in.Association.Close()
		}
	}()
	for round := 0; round < 3; round++ {
		socket, err := client.DialUDP(context.Background(), service.id.ID, 53)
		if err != nil {
			t.Fatal(err)
		}
		select {
		case <-socket.Done():
		case <-time.After(5 * time.Second):
			t.Fatal("the association did not end")
		}
		if _, err := socket.Receive(nil); err != nil {
			t.Fatalf("what arrived before the end is gone: %v", err)
		}
		socket.Close()
		if _, err := socket.Receive(nil); err == nil {
			t.Fatal("a closed association still returns datagrams")
		}
		client.mu.Lock()
		c := client.conns[service.id.ID]
		client.mu.Unlock()
		c.udp.mu.Lock()
		queued := c.udp.queued
		c.udp.mu.Unlock()
		if queued != 0 {
			t.Fatalf("round %d: %d bytes stay charged with no association open", round, queued)
		}
	}
}

// Closing a connection says nothing about the policy, so a stream that arrives
// at that moment must not be answered as a denied one.
func TestStreamOnAClosingConnectionIsNotDenied(t *testing.T) {
	service, client := pair(t)
	service.echo(80)
	stream, err := client.DialTCP(context.Background(), service.id.ID, 80, true)
	if err != nil {
		t.Fatal(err)
	}
	stream.Close()
	service.Session.mu.Lock()
	c := service.conns[client.id.ID]
	service.Session.mu.Unlock()
	c.closed.Store(true)
	stream, err = client.DialTCP(context.Background(), service.id.ID, 80, true)
	if err != nil {
		t.Fatal(err)
	}
	exchange(t, stream, []byte("again"))
}

func TestSimultaneousDials(t *testing.T) {
	f := newFabric(t)
	a, b := f.node(), f.node()
	a.allow(b, access{in: []string{"*"}, out: []string{"*"}})
	b.allow(a, access{in: []string{"*"}, out: []string{"*"}})
	a.start().echo(80)
	b.start().echo(80)
	for round := 0; round < 20; round++ {
		var both sync.WaitGroup
		for _, side := range [][2]*member{{a, b}, {b, a}} {
			both.Add(1)
			go func() {
				defer both.Done()
				// A stream on the connection that loses may still break.
				var last error
				for try := 0; try < 3; try++ {
					stream, err := side[0].DialTCP(context.Background(), side[1].id.ID, 80, true)
					if err != nil {
						t.Error(err)
						return
					}
					_ = stream.SetDeadline(time.Now().Add(10 * time.Second))
					if _, last = stream.Write([]byte("x")); last == nil {
						_, last = io.ReadFull(stream, make([]byte, 1))
					}
					stream.Close()
					if last == nil {
						return
					}
				}
				t.Error(last)
			}()
		}
		both.Wait()
		for _, m := range []*member{a, b} {
			for _, c := range func() []*conn { m.Session.mu.Lock(); defer m.Session.mu.Unlock(); return m.connections() }() {
				c.close(wire.CloseNoError)
			}
		}
	}
}

// hostile connects with an engine of its own, so it can send what this package
// never would.
func (m *member) hostile(target *member) (*quic.Conn, error) {
	if m.raw == nil {
		m.raw = &quic.Transport{Conn: m.path.socket}
		m.t.Cleanup(func() { m.raw.Close() })
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return m.raw.Dial(ctx, m.path.Addr(target.id.ID),
		m.id.Client(wire.PeerALPN, "node", identity.Only(target.id.ID)), &quic.Config{EnableDatagrams: true})
}

func TestStrangersAreRefusedInTheHandshake(t *testing.T) {
	f := newFabric(t)
	service, stranger, known := f.node(), f.node(), f.node()
	service.allow(known, access{in: []string{"*"}})
	service.start().echo(80)
	if qc, err := stranger.hostile(service); err == nil {
		// The client may finish first; the refusal has to follow at once.
		select {
		case <-qc.Context().Done():
		case <-time.After(3 * time.Second):
			t.Fatal("a node outside the map is connected")
		}
	}
	// Someone who holds an allowed node's address, but not its key.
	f.mu.Lock()
	f.nodes[known.id.ID], f.nodes[stranger.id.ID] = f.nodes[stranger.id.ID], f.nodes[known.id.ID]
	f.mu.Unlock()
	if qc, err := stranger.hostile(service); err == nil {
		select {
		case <-qc.Context().Done():
		case <-time.After(3 * time.Second):
			t.Fatal("another node's address was enough to connect")
		}
	}
	if _, _, connected := service.Peer(known.id.ID); connected {
		t.Fatal("the stranger took the place of the known node")
	}
}

func TestMalformedStreams(t *testing.T) {
	f := newFabric(t)
	service, attacker := f.node(), f.node()
	service.allow(attacker, access{in: []string{"*"}, out: []string{"*"}})
	service.start().echo(80)
	qc, err := attacker.hostile(service)
	if err != nil {
		t.Fatal(err)
	}
	reply := func(sent []byte, end bool) ([]byte, error) {
		stream, err := qc.OpenStreamSync(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		_, _ = stream.Write(sent)
		if end {
			_ = stream.Close()
		}
		_ = stream.SetDeadline(time.Now().Add(15 * time.Second))
		return io.ReadAll(stream)
	}
	status := func(status wire.Status) string { return string([]byte{byte(status)}) }
	via := wire.StreamHeader{Type: wire.StreamTCPVia, Port: 80}
	via.Target, _ = wire.ParseViaTarget("10.0.0.1")
	for name, test := range map[string]struct {
		sent []byte
		want string
		code quic.StreamErrorCode
	}{
		"unknown type":      {sent: []byte{0x7f, 1, 2}, code: wire.ResetUnknownType},
		"port zero":         {sent: []byte{1, 0, 0}, code: wire.ResetMalformed},
		"cut header":        {sent: []byte{1, 0}, code: wire.ResetMalformed},
		"nothing":           {code: wire.ResetMalformed},
		"ping and more":     {sent: append(wire.StreamHeader{Type: wire.StreamPing}.Encode(), 1), code: wire.ResetMalformed},
		"ping":              {sent: wire.StreamHeader{Type: wire.StreamPing, Nonce: [8]byte{1}}.Encode(), want: "\x01\x00\x00\x00\x00\x00\x00\x00"},
		"route via a host":  {sent: via.Encode(), want: status(wire.StatusNotPublished)},
		"port not on offer": {sent: wire.StreamHeader{Type: wire.StreamTCP, Port: 9}.Encode(), want: status(wire.StatusNotPublished)},
	} {
		got, err := reply(test.sent, true)
		reset, _ := err.(*quic.StreamError)
		if string(got) != test.want || (test.code != 0) != (reset != nil) || reset != nil && reset.ErrorCode != test.code {
			t.Errorf("%s: %x, %v", name, got, err)
		}
	}
	// Datagrams for flows that do not exist or make no sense are counted.
	lost := wire.UDPDatagram{Flow: 7, Payload: []byte("x")}
	for _, frame := range [][]byte{{}, {0xff}, lost.Append(nil)} {
		_ = qc.SendDatagram(frame)
	}
	deadline := time.Now().Add(3 * time.Second)
	// Datagrams are read once the peer has an association.
	if _, err := service.ListenUDP(53); err != nil {
		t.Fatal(err)
	}
	stream, _ := qc.OpenStreamSync(context.Background())
	_, _ = stream.Write(wire.StreamHeader{Type: wire.StreamUDP, Port: 53}.Encode())
	for service.Dropped(DropReceive)+service.Dropped(DropInvalidFragment) < 2 {
		if time.Now().After(deadline) {
			t.Fatal("bad datagrams were not counted")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if qc.Context().Err() != nil {
		t.Fatal("bad streams ended the connection")
	}
}

// One peer can hold only so many associations.
func TestAssociationsPerPeerAreBounded(t *testing.T) {
	service, client := pair(t)
	listener, _ := service.ListenUDP(53)
	go func() {
		for {
			if _, err := listener.Accept(); err != nil {
				return
			}
		}
	}()
	var last *wire.Error
	opened := 0
	for ; opened <= maxFlows; opened++ {
		if _, last = client.DialUDP(context.Background(), service.id.ID, 53); last != nil {
			break
		}
	}
	if last == nil || opened != maxFlows {
		t.Fatalf("%d associations, then %v", opened, last)
	}
}

// A listener nobody serves takes a bounded number of connections.
func TestBacklogIsBounded(t *testing.T) {
	service, client := pair(t)
	if _, err := service.ListenTCP(80, nil); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < listenerBacklog; i++ {
		if _, err := client.DialTCP(context.Background(), service.id.ID, 80, false); err != nil {
			t.Fatalf("connection %d: %v", i, err)
		}
	}
	_, err := client.DialTCP(context.Background(), service.id.ID, 80, false)
	expect(t, err, wire.CodePeerUnreachable)
}

// Somebody who writes a peer's address on their packets must not keep that peer
// out for as long as a handshake may take.
func TestAForgedFirstPacketDoesNotShutOutThePeer(t *testing.T) {
	service, client := pair(t)
	service.Session.mu.Lock()
	forged := &admission{peer: client.id.ID, started: time.Now(), cancel: func() {}}
	service.handshakes[client.id.ID] = forged
	service.Session.mu.Unlock()
	listener, err := service.ListenTCP(80, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := client.DialTCP(ctx, service.id.ID, 80, false); err != nil {
		t.Fatalf("the peer is shut out: %v", err)
	}
}

// Peers that never answer fill every place; one that does still gets in, and
// one that proved its address is not pushed out again.
func TestAFullTableGivesWayToAPeerThatAnswers(t *testing.T) {
	service, client := pair(t)
	var cancelled []int
	service.Session.mu.Lock()
	for i := 0; i < maxHandshakes; i++ {
		a := &admission{peer: wire.NodeID{byte(i + 1)}, started: time.Unix(int64(i), 0), cancel: func() { cancelled = append(cancelled, i) }}
		service.handshakes[a.peer] = a
	}
	service.Session.mu.Unlock()
	from := service.path.Addr(client.id.ID)
	if !service.contended(from) {
		t.Fatal("a full table does not ask for proof of address")
	}
	if _, err := service.admit(context.Background(), &quic.ClientInfo{RemoteAddr: from}); err == nil {
		t.Fatal("an unproven address took a place")
	}
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	if _, err := service.admit(ctx, &quic.ClientInfo{RemoteAddr: from, AddrVerified: true}); err != nil {
		t.Fatal(err)
	}
	if len(cancelled) != 1 || cancelled[0] != 0 {
		t.Fatalf("ended %v, not only the oldest", cancelled)
	}
	if _, err := service.admit(ctx, &quic.ClientInfo{RemoteAddr: from, AddrVerified: true}); err == nil {
		t.Fatal("a second handshake pushed out a proven one")
	}
}

// A failed handshake gives its slot back.
func TestHandshakeSlotsAreReturned(t *testing.T) {
	f := newFabric(t)
	service, stranger := f.node(), f.node()
	service.start()
	for i := 0; i < 3; i++ {
		if qc, err := stranger.hostile(service); err == nil {
			<-qc.Context().Done()
		}
	}
	deadline := time.Now().Add(2 * handshakeTimeout)
	for {
		service.Session.mu.Lock()
		held := len(service.handshakes)
		service.Session.mu.Unlock()
		if held == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d slots are still taken", held)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// A node that runs for months loses many connections. None of them may stay
// reachable because a stream on it never heard that its end arrived.
func TestALostConnectionIsForgotten(t *testing.T) {
	service, client := pair(t)
	listener, _ := service.ListenTCP(80, nil)
	for _, closedFirst := range []bool{true, false} {
		stream, err := client.DialTCP(context.Background(), service.id.ID, 80, true)
		if err != nil {
			t.Fatal(err)
		}
		in, err := listener.Accept(nil)
		if err != nil {
			t.Fatal(err)
		}
		if closedFirst {
			// The peer never reads, so the end stays unacknowledged.
			_ = stream.SetWriteDeadline(time.Now().Add(200 * time.Millisecond))
			_, _ = stream.Write(make([]byte, 32<<20))
			_ = stream.CloseWrite()
			client.mu.Lock()
			waiting := len(client.finishing)
			client.mu.Unlock()
			if waiting != 1 {
				t.Fatalf("%d streams wait for the peer, not 1", waiting)
			}
		}
		stream.conn.close(wire.CloseNoError)
		<-in.Stream.conn.qc.Context().Done()
		_ = stream.Close()
		_ = in.Stream.Close()
	}
	// The side that did not close the connection cleans up a moment later.
	deadline := time.Now().Add(5 * time.Second)
	for _, m := range []*member{service, client} {
		for {
			m.Session.mu.Lock()
			left := len(m.finishing)
			m.Session.mu.Unlock()
			if left == 0 {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("%d streams of lost connections are kept", left)
			}
			time.Sleep(5 * time.Millisecond)
		}
	}
}

func TestShutdownDeliversWhatWasWritten(t *testing.T) {
	service, client := pair(t)
	listener, _ := service.ListenTCP(80, nil)
	stream, err := client.DialTCP(context.Background(), service.id.ID, 80, true)
	if err != nil {
		t.Fatal(err)
	}
	in, err := listener.Accept(nil)
	if err != nil {
		t.Fatal(err)
	}
	payload := make([]byte, 200_000)
	if _, err := stream.Write(payload); err != nil {
		t.Fatal(err)
	}
	_ = stream.Close()
	got := make(chan int, 1)
	go func() {
		data, _ := io.ReadAll(in.Stream)
		got <- len(data)
	}()
	if lost, _ := client.Shutdown(5 * time.Second); lost != 0 {
		t.Fatalf("%d streams were cut off", lost)
	}
	if n := <-got; n != len(payload) {
		t.Fatalf("%d bytes arrived", n)
	}
}

func FuzzStreamHeaderReader(f *testing.F) {
	f.Add([]byte{1, 0, 80})
	f.Add(wire.StreamHeader{Type: wire.StreamPing}.Encode())
	f.Fuzz(func(t *testing.T, data []byte) {
		reader := bytes.NewReader(data)
		header, err := readHeader(reader)
		if err != nil {
			return
		}
		// Whatever was consumed is exactly the header, so the rest belongs to
		// the connection.
		if used := len(data) - reader.Len(); !bytes.Equal(header.Encode(), data[:used]) {
			t.Fatalf("%x was read as %x", data[:used], header.Encode())
		}
	})
}

// The reassembler never delivers bytes nobody sent, never delivers a packet
// twice and accounts for all memory it holds.
func FuzzReassembler(f *testing.F) {
	f.Add([]byte{0, 0, 4, 4, 0, 4, 4, 8})
	f.Fuzz(func(t *testing.T, data []byte) {
		var r reassembler
		var a assembly
		now := time.Now()
		delivered := map[uint64]bool{}
		for ; len(data) >= 4; data = data[4:] {
			packet, offset, size, total := uint64(data[0]%16), int(data[1])*8, int(data[2])*8, 1+int(data[3])*8
			payload := make([]byte, size)
			for i := range payload {
				payload[i] = byte(packet) + byte(offset+i)
			}
			d := wire.UDPDatagram{Flow: 1, Payload: payload,
				Fragment: &wire.Fragment{Packet: packet, Offset: uint16(offset), Total: uint16(total)}}
			d2, err := wire.DecodeUDPDatagram(d.Append(nil))
			if err != nil {
				continue
			}
			now = now.Add(10 * time.Millisecond)
			r.expire(&a, now)
			whole, result := r.push(&a, &d2, now)
			if result == complete {
				if delivered[packet] || len(whole) != total {
					t.Fatalf("packet %d of %d bytes came out with %d", packet, total, len(whole))
				}
				delivered[packet] = true
				for i, b := range whole {
					if b != byte(packet)+byte(i) {
						t.Fatalf("byte %d of packet %d was made up", i, packet)
					}
				}
			}
			held := 0
			for _, p := range a.parts {
				held += p.cost()
			}
			if held != r.memory || r.memory > maxPartialMemory || len(a.parts) > maxPartial {
				t.Fatalf("%d bytes held, %d accounted, %d packets", held, r.memory, len(a.parts))
			}
		}
		if r.discard(&a); r.memory != 0 {
			t.Fatalf("%d bytes leaked", r.memory)
		}
	})
}

func TestExpireDatagramsReportsReassemblyTimeout(t *testing.T) {
	s := &Session{}
	var reasons []Drop
	var gotPeer *wire.NodeID
	var gotPort *uint16
	s.SetOnDrop(func(reason Drop, peer *wire.NodeID, port *uint16) {
		reasons = append(reasons, reason)
		gotPeer = peer
		gotPort = port
	})
	var peerID wire.NodeID
	peerID[0] = 0x42
	a := &Association{flow: &flow{peer: peerID, port: 5353}}
	c := &conn{session: s, peer: peerID}
	c.udp.flows = map[bool]map[uint64]*Association{
		true:  {1: a},
		false: {},
	}
	d := wire.UDPDatagram{
		Flow:    1,
		Payload: []byte("part"),
		Fragment: &wire.Fragment{
			Packet: 1,
			Offset: 0,
			Total:  16,
		},
	}
	if _, result := c.udp.assembler.push(&a.parts, &d, time.Now().Add(-2*partialLifetime)); result != pending {
		t.Fatalf("expected pending partial datagram, got %v", result)
	}
	c.expireDatagrams()
	if got := s.Dropped(DropReassemblyTimeout); got != 1 {
		t.Fatalf("Dropped(DropReassemblyTimeout) = %d, want 1", got)
	}
	if len(reasons) != 1 || reasons[0] != DropReassemblyTimeout || reasons[0].String() != "udp_reassembly_timeout" {
		t.Fatalf("OnDrop reasons = %v, want [udp_reassembly_timeout]", reasons)
	}
	if gotPeer == nil || *gotPeer != peerID {
		t.Fatalf("OnDrop peer = %v, want %v", gotPeer, peerID)
	}
	if gotPort == nil || *gotPort != 5353 {
		t.Fatalf("OnDrop port = %v, want 5353", gotPort)
	}
}

func TestShutdownIncompleteReportsUndeliveredBytes(t *testing.T) {
	service, client := pair(t)
	listener, _ := service.ListenTCP(80, nil)
	stream, err := client.DialTCP(context.Background(), service.id.ID, 80, true)
	if err != nil {
		t.Fatal(err)
	}
	in, err := listener.Accept(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Stream.Close()

	payload := bytes.Repeat([]byte("a"), 8192)
	if _, err := stream.Write(payload); err != nil {
		t.Fatal(err)
	}
	// Finish write side while holding the peer from reading, and freeze progress
	// acknowledgement by using an immediate shutdown deadline after blocking delivery.
	// Simulate an unacknowledged finishing stream directly via a zero deadline when
	// the peer has not acknowledged the FIN yet, or via a blackholed stream.
	_ = stream.CloseWrite()
	// Ensure stream is still pending acknowledgement by checking with a fresh synthetic
	// unacknowledged stream if loopback already ACKed the small payload.
	unack, undelivered := client.Shutdown(0)
	if unack > 0 {
		if undelivered < uint64(len(payload)) {
			t.Fatalf("undeliveredBytes = %d, want >= %d", undelivered, len(payload))
		}
		return
	}

	// Deterministic check when loopback ACKed before Shutdown(0): construct a
	// finishing stream whose progress channel never closes and verify Shutdown
	// returns its written byte count as the upper bound.
	service2, client2 := pair(t)
	l2, _ := service2.ListenTCP(81, nil)
	s2, err := client2.DialTCP(context.Background(), service2.id.ID, 81, true)
	if err != nil {
		t.Fatal(err)
	}
	in2, err := l2.Accept(nil)
	if err != nil {
		t.Fatal(err)
	}
	defer in2.Stream.Close()
	if _, err := s2.Write(payload); err != nil {
		t.Fatal(err)
	}
	// Replace progress with an unclosed channel to deterministically simulate
	// an unacknowledged FIN when the shutdown deadline expires.
	s2.progress = &progress{done: make(chan struct{})}
	client2.mu.Lock()
	client2.finishing[s2] = true
	client2.mu.Unlock()

	unack, undelivered = client2.Shutdown(20 * time.Millisecond)
	if unack != 1 {
		t.Fatalf("unacknowledged = %d, want 1", unack)
	}
	if undelivered != uint64(len(payload)) {
		t.Fatalf("undeliveredBytes = %d, want %d", undelivered, len(payload))
	}
}

// Data nobody reads must not stop the other streams of the connection.
func TestUnreadStreamsLeaveRoomForOthers(t *testing.T) {
	service, client := pair(t)
	service.allow(client, access{in: []string{"tcp:80-81"}})
	service.echo(81)
	listener, err := service.ListenTCP(80, nil)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		for {
			in, err := listener.Accept(nil)
			if err != nil {
				return
			}
			go in.Stream.Write(make([]byte, 1<<20))
		}
	}()
	for range 2 {
		if _, err := client.DialTCP(context.Background(), service.id.ID, 80, true); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(time.Second)
	stream, err := client.DialTCP(context.Background(), service.id.ID, 81, true)
	if err != nil {
		t.Fatal(err)
	}
	exchange(t, stream, []byte("not stuck"))
}

func TestAReplacedConnectionStillHandsOverWhatArrived(t *testing.T) {
	service, client := pair(t)
	service.allow(client, access{in: []string{"tcp:80"}, out: []string{"*"}})
	client.allow(service, access{in: []string{"tcp:80"}, out: []string{"*"}})
	client.echo(80)
	listener, err := service.ListenTCP(80, nil)
	if err != nil {
		t.Fatal(err)
	}
	sent := bytes.Repeat([]byte("x"), 64<<10)
	accepted := make(chan *Stream, 1)
	go func() {
		in, err := listener.Accept(nil)
		if err == nil {
			accepted <- in.Stream
		}
	}()
	out, werr := client.DialTCP(context.Background(), service.id.ID, 80, true)
	if werr != nil {
		t.Fatal(werr)
	}
	if _, err := out.Write(sent); err != nil {
		t.Fatal(err)
	}
	in := <-accepted
	time.Sleep(time.Second)
	// The client forgets the connection, as after a restart, and dials again.
	client.mu.Lock()
	delete(client.conns, service.id.ID)
	client.mu.Unlock()
	if _, werr := client.DialTCP(context.Background(), service.id.ID, 80, true); werr != nil {
		t.Fatal(werr)
	}
	time.Sleep(200 * time.Millisecond)
	got := make([]byte, len(sent))
	if _, err := io.ReadFull(in, got); err != nil {
		t.Fatal(err)
	}
}
