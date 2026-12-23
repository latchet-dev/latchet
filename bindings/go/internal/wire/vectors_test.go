package wire

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/rand"
	"os"
	"sort"
	"strconv"
	"strings"
	"testing"
)

const vectorFile = "testdata/vectors.txt"

// The vectors were answered by the Rust implementation, and its tests read the
// same file.
func TestSharedVectors(t *testing.T) {
	checked := 0
	readLines(t, vectorFile, func(number int, line string) {
		if line == "" || line[0] == '#' {
			return
		}
		parts := strings.SplitN(line, " ", 3)
		if got := describe(parts[0], unhex(t, parts[1])); got != parts[2] {
			t.Errorf("line %d: %s\n got %s\nwant %s", number, parts[0], got, parts[2])
		}
		checked++
	})
	if checked < 100 {
		t.Fatalf("only %d vectors were read", checked)
	}
}

// TestWriteDifferentialInputs and TestCompareDifferentialAnswers are the two
// halves of scripts/diff-wire.sh.
func TestWriteDifferentialInputs(t *testing.T) {
	path := os.Getenv("LATCHET_WIRE_INPUTS")
	if path == "" {
		t.Skip("run by scripts/diff-wire.sh")
	}
	count, _ := strconv.Atoi(os.Getenv("LATCHET_WIRE_COUNT"))
	seed, _ := strconv.ParseInt(os.Getenv("LATCHET_WIRE_SEED"), 10, 64)
	var out bytes.Buffer
	g := newGenerator(seed)
	for _, input := range g.seeds {
		fmt.Fprintf(&out, "%s -%x\n", input.parser, input.data)
	}
	for i := 0; i < count; i++ {
		input := g.next()
		fmt.Fprintf(&out, "%s -%x\n", input.parser, input.data)
	}
	if err := os.WriteFile(path, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestCompareDifferentialAnswers(t *testing.T) {
	inputs, answers := os.Getenv("LATCHET_WIRE_INPUTS"), os.Getenv("LATCHET_WIRE_OUTPUTS")
	if inputs == "" || answers == "" {
		t.Skip("run by scripts/diff-wire.sh")
	}
	var expected []string
	readLines(t, answers, func(_ int, line string) { expected = append(expected, line) })
	accepted, refused := map[string]int{}, map[string]int{}
	vectors := os.Getenv("LATCHET_WIRE_VECTORS")
	var kept bytes.Buffer
	kept.WriteString("# parser input answer, checked by the Go and by the Rust implementation.\n" +
		"# Written by scripts/diff-wire.sh; do not edit.\n")
	readLines(t, inputs, func(number int, line string) {
		parser, input, _ := strings.Cut(line, " ")
		got, want := describe(parser, unhex(t, input)), expected[number-1]
		if got != want {
			t.Errorf("%s %s\n input %q\n   go %s\n rust %s", parser, input, unhex(t, input), got, want)
		}
		count := accepted
		if want == "refused" {
			count = refused
		}
		count[parser]++
		if count[parser] <= 12 && len(line) < 9000 {
			fmt.Fprintf(&kept, "%s %s\n", line, want)
		}
	})
	var parsers []string
	for parser := range refused {
		parsers = append(parsers, parser)
	}
	sort.Strings(parsers)
	for _, parser := range parsers {
		t.Logf("%-14s accepted %6d refused %6d", parser, accepted[parser], refused[parser])
		if accepted[parser] == 0 {
			t.Errorf("no valid input for %s was tried", parser)
		}
	}
	if vectors != "" && !t.Failed() {
		if err := os.WriteFile(vectors, kept.Bytes(), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func readLines(t *testing.T, path string, visit func(number int, line string)) {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(nil, 16<<20)
	for number := 1; scanner.Scan(); number++ {
		visit(number, scanner.Text())
	}
	if err := scanner.Err(); err != nil {
		t.Fatal(err)
	}
}

func unhex(t *testing.T, text string) []byte {
	t.Helper()
	data, err := hex.DecodeString(strings.TrimPrefix(text, "-"))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

type sample struct {
	parser string
	data   []byte
}

// document is a JSON input that is changed as a tree, so that most mutations
// get past the JSON layer and reach the checks behind it.
type document struct {
	tree any
	wrap func(encoded []byte) sample
}

type generator struct {
	rand      *rand.Rand
	seeds     []sample
	documents []document
	words     []string
}

func newGenerator(seed int64) *generator {
	g := &generator{rand: rand.New(rand.NewSource(seed))}
	g.binarySeeds()
	g.documentSeeds()
	for _, d := range g.documents {
		collectWords(d.tree, &g.words)
		g.seeds = append(g.seeds, d.wrap(encodeJSON(d.tree)))
	}
	g.words = append(g.words, "", "*", "icmp", "tcp:1", "udp:1-65535", "tcp:01", "tcp:65536", "*.example.com", "*.*",
		"0.0.0.0/0", "0.0.0.0/32", "10.0.0.1/8", "010.0.0.1", "1.2.3", "EXAMPLE.com", "exämple.com", "a..b", "a.",
		"-a.example.com", "::", "::1", "fd00::1", "::ffff:1.2.3.4", "[::1]:80", "[fd00::1%eth0]:80", "[fd00::1]:80",
		"1.2.3.4:0", "1.2.3.4:+5", "1.2.3.4:05", "0.0.0.0:5", "[::]:5", "example.com:443", "+1", "wpad", "null",
		strings.Repeat("a", 63), strings.Repeat("a", 64), strings.Repeat("a.", 126)+"a", strings.Repeat("a", 256))
	return g
}

func collectWords(tree any, words *[]string) {
	switch tree := tree.(type) {
	case Object:
		for _, name := range names(tree) {
			*words = append(*words, name)
			collectWords(tree[name], words)
		}
	case []any:
		for _, item := range tree {
			collectWords(item, words)
		}
	case string:
		*words = append(*words, tree)
	}
}

func names(object Object) []string {
	out := make([]string, 0, len(object))
	for name := range object {
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

func encodeJSON(tree any) []byte {
	out, err := json.Marshal(tree)
	if err != nil {
		panic(err)
	}
	return out
}

func testKey(seed byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, 32))
}

func testNode(seed byte) NodeID { return NodeID(testKey(seed).Public().(ed25519.PublicKey)) }

var testNetwork = NetworkID{9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9}

func (g *generator) add(parser string, data ...[]byte) {
	for _, d := range data {
		g.seeds = append(g.seeds, sample{parser, d})
	}
}

func (g *generator) binarySeeds() {
	sign := func(data []byte) []byte { return ed25519.Sign(testKey(1), data) }
	from, to := testNode(1), testNode(2)
	candidates := func(texts ...string) (out []Candidate) {
		for i, text := range texts {
			addr, err := ParseAddr(text)
			if err != nil {
				panic(err)
			}
			out = append(out, Candidate{Addr: addr, Kind: EndpointKind(i % 3)})
		}
		return out
	}
	addrs := candidates("192.0.2.1:41641", "[2001:db8::1]:443", "10.0.0.1:1", "[fe80::1]:65535")
	for _, c := range addrs {
		ping := Ping{Tx: TxID{1, 2, 3}, From: from, To: to, Time: 1_760_000_000, Target: c.Addr}
		pong := Pong{Tx: TxID{1, 2, 3}, From: from, To: to, Observed: c.Addr}
		g.add("ping", ping.Encode(sign))
		g.add("pong", pong.Encode(sign))
	}
	unspecified := Pong{From: from, To: to, Observed: Unspecified}
	g.add("pong", unspecified.Encode(sign))
	for n := 1; n <= len(addrs); n++ {
		callme := Callme{From: from, To: to, Time: 5, Candidates: addrs[:n]}
		g.add("callme", callme.Encode(sign))
	}

	nonce := bytes.Repeat([]byte{7}, 16)
	addr := appendAddr(nil, addrs[0].Addr)
	addr6 := appendAddr(nil, addrs[1].Addr)
	signature := bytes.Repeat([]byte{8}, 64)
	join := func(parts ...[]byte) []byte { return bytes.Join(parts, nil) }
	relay := [][]byte{
		join([]byte{relayChallenge}, nonce, nonce, addr),
		join([]byte{relayChallenge}, nonce, nonce, addr6),
		join([]byte{relayAuthOK}, nonce, []byte{0, 5}, addr, signature),
		join([]byte{relayAuthOK}, nonce, []byte{0, 60}, addr6, signature),
		join([]byte{relayAuthErr}, nonce, []byte{3}),
		join([]byte{relayRecv}, from[:], []byte("payload")),
		join([]byte{relayPeerGone}, nonce, to[:]),
		join([]byte{relayKeepaliveAck}, nonce, addr),
		AppendHello(nil, Nonce(nonce), from),
		AppendKeepalive(nil, Nonce(nonce)),
		AppendSend(nil, Nonce(nonce), to, []byte("payload")),
		AppendAuth(nil, Nonce(nonce), from, [16]byte(nonce), Ticket{Payload: []byte("{}"), Signature: signature}, signature),
		join([]byte{relayRecv}, from[:], make([]byte, MaxRelayPayload)),
		join([]byte{relayRecv}, from[:], make([]byte, MaxRelayPayload+1)),
	}
	g.add("relay", relay...)
	var stream []byte
	for _, message := range relay[:8] {
		stream = append(binary.BigEndian.AppendUint16(stream, uint16(len(message))), message...)
	}
	g.add("relay_tcp", stream, stream[:40], nil, []byte{0}, []byte{0, 0}, []byte{5, 0x79}, []byte{5, 0x78, 1})

	target := func(text string) ViaTarget {
		t, ok := ParseViaTarget(text)
		if !ok {
			panic(text)
		}
		return t
	}
	for _, h := range []StreamHeader{
		{Type: StreamTCP, Port: 80}, {Type: StreamPing, Nonce: [8]byte{1, 2}}, {Type: StreamUDP, Port: 53},
		{Type: StreamTCPVia, Port: 443, Target: target("db.example.com")},
		{Type: StreamUDPVia, Port: 53, Target: target("10.1.2.3")},
		{Type: StreamICMP, Target: target("10.1.2.3")}, {Type: StreamL3},
	} {
		g.add("stream_header", h.Encode(), append(h.Encode(), 1, 2, 3))
	}
	g.add("stream_header", []byte{4, 0, 80, 1, '*'}, []byte("\x04\x00\x50\x05A.com"), []byte{7})
	for _, d := range []UDPDatagram{
		{Payload: []byte("x")}, {Flow: 300, ToInitiator: true}, {Flow: 70000, Payload: make([]byte, 1200)},
		{Flow: 1, Fragment: &Fragment{Packet: 9, Offset: 3, Total: 10}, Payload: []byte("1234567")},
		{Flow: 1, Fragment: &Fragment{Packet: 9, Offset: 3, Total: 9}, Payload: []byte("1234567")},
		{Flow: 1, Fragment: &Fragment{Packet: 9, Total: 65535}, Payload: []byte("1234567")},
	} {
		g.add("udp_datagram", d.Append(nil))
	}
	for _, value := range []uint64{0, 63, 64, 16383, 16384, 1<<30 - 1, 1 << 30, MaxVarint} {
		encoded := AppendVarint(nil, value)
		g.add("varint", encoded, append(encoded, 0))
		g.add("flow_reply", append([]byte{0}, encoded...))
	}
	g.add("varint", nil, []byte{0x40, 0x01}, []byte{0xc0})
	g.add("flow_reply", nil, []byte{0}, []byte{1}, []byte{2}, []byte{3}, []byte{4}, []byte{5}, []byte{200}, []byte{1, 1})
	for _, text := range []string{"example.com:443", "[fd00::1]:443", "1.2.3.4:5", "localhost:1", " a:1", "a:0", "A.b:80", "a_b:1"} {
		g.add("endpoint", []byte(text))
	}
	for _, text := range []string{"10.0.0.1", "db.internal", "*.x.y", "10.0.0.0/8", "DB.Internal", "1.2.3", "::1"} {
		g.add("via_target", []byte(text))
	}
	g.add("short_key", []byte(testShortKey), []byte(" "+testShortKey+"\n"), []byte(testShortKey+"."))
	g.add("json", []byte(`{"a":[1,-1,0,{"b":null}],"c":"\u00e9\ud83d\ude00\n","d":9007199254740991}`),
		[]byte(` { } `), []byte(`{"a":1,"a":2}`), []byte(`{"a":1.0}`), []byte(`{"a":-0}`), []byte(`{"a":1e3}`),
		[]byte(`{"a":9007199254740992}`), []byte(`{"a":"\ud800"}`), []byte("{\"a\":\"\xff\"}"), []byte(`[1]`),
		[]byte(`{"a":`+strings.Repeat("[", 31)+strings.Repeat("]", 31)+`}`),
		[]byte(`{"a":`+strings.Repeat("[", 32)+strings.Repeat("]", 32)+`}`))
}

func lockGrant() []byte {
	out := append([]byte("latchet-lock-grant-3"), testNetwork[:]...)
	out = append(out, 1, 3, 'w', 'e', 'b', 0, 1, 0, 0, 0, 0, 0, 0, 1, 0, 0, 1)
	out = append(out, make([]byte, 32)...)
	out = binary.BigEndian.AppendUint64(out, 1)
	return append(append(out, 1, 'n'), make([]byte, 64)...)
}

func lockMember() []byte {
	out := append([]byte("latchet-lock-member-2"), make([]byte, 48)...)
	out = append(append(out, 1, 'n'), make([]byte, 8)...)
	return append(append(out, 0), make([]byte, 64)...)
}

func strs(items ...string) []any { return anyList(items) }

func (g *generator) peer(seed byte, name string) Object {
	key := testNode(seed)
	return Object{
		"key": key.String(), "name": name, "ip6": NodeIP6(testNetwork, key).String(), "tags": strs("a", "b"),
		"online": true, "home_relay": "r1",
		"endpoints": []any{
			Object{"addr": "10.0.0.1:5", "kind": "host"}, Object{"addr": "[2001:db8::1]:5", "kind": "host"},
			Object{"addr": "192.0.2.1:5", "kind": "reflexive"}, Object{"addr": "192.0.2.1:6", "kind": "manual"},
		},
		"services": []any{
			Object{"proto": "tcp", "port": int64(80)}, Object{"proto": "tcp", "port": int64(443), "available": false},
			Object{"proto": "udp", "port": int64(53)},
		},
		"allow_in": strs("tcp:80", "tcp:90-100", "udp:53", "icmp"), "allow_out": strs("*"),
		"lock":   Object{"grant": EncodeBase64(lockGrant()), "member": EncodeBase64(lockMember())},
		"offers": strs("router"), "paused": true,
	}
}

func (g *generator) documentSeeds() {
	plain := func(parser string) func([]byte) sample {
		return func(encoded []byte) sample { return sample{parser, encoded} }
	}
	self := testNode(1)
	ticket := Object{"node": self.String(), "net": testNetwork.String(), "exp": int64(1_760_003_600)}
	signature := EncodeBase64(make([]byte, 64))
	keys := []string{testNode(2).String(), testNode(3).String()}
	sort.Strings(keys)
	relayKeys := []string{testNode(5).String(), testNode(6).String()}
	small := Object{
		"version": int64(4), "network": Object{"id": testNetwork.String(), "suffix": "latchet.internal"},
		"self": Object{"key": self.String(), "name": "me", "ip6": NodeIP6(testNetwork, self).String(),
			"tags": []any{}, "expires_at": nil},
		"peers": []any{}, "relays": []any{}, "endpoints": []any{}, "server_time": int64(1_760_000_000),
		"relay_ticket": Object{"payload": EncodeBase64(encodeJSON(ticket)), "sig": signature},
	}
	full := cloneTree(small).(Object)
	full["self"].(Object)["routes_out"] = []any{
		Object{"name": "lab", "via": testNode(2).String(), "standby": strs(testNode(3).String()),
			"targets": strs("10.0.0.1", "10.0.0.0/8", "10.0.0.0/16", "*.lab.example.com", "db.example.com"), "ports": strs("tcp:5432")},
		Object{"name": "out", "via": testNode(3).String(), "targets": strs("0.0.0.0/0"), "ports": strs("*", "icmp")},
	}
	full["self"].(Object)["routes_in"] = []any{Object{"name": "lab", "src": strs(keys...), "targets": strs("10.0.0.0/8"), "ports": strs("udp:1-9")}}
	full["self"].(Object)["expires_at"] = int64(1_800_000_000)
	full["peers"] = []any{g.peer(2, "alpha"), g.peer(3, "beta")}
	full["relays"] = []any{
		Object{"id": "r1", "key": relayKeys[0], "udp": strs("192.0.2.9:3478"), "tcp": strs("192.0.2.9:443", "[2001:db8::9]:443"), "region": "eu"},
		Object{"id": "r2", "key": relayKeys[1], "udp": []any{}, "tcp": strs("192.0.2.9:443"), "region": "us"},
	}
	full["endpoints"] = []any{Object{"name": "web", "listen": "tcp:443", "target": testNode(2).String(), "port": "tcp:80",
		"allow_cidrs": strs("0.0.0.0/0", "10.0.0.0/8"), "expires_at": nil}}
	full["server_key_next"] = Object{"key": testNode(8).String(), "at": int64(1_770_000_000), "sig": strings.Repeat("ab", 64)}
	full["lock_policy"] = EncodeBase64([]byte("policy"))
	full["names"] = []any{
		Object{"name": "*.corp.example.com", "targets": []any{Object{"kind": "node", "key": self.String()}}},
		Object{"name": "db.corp", "targets": []any{Object{"kind": "node", "key": keys[0]}, Object{"kind": "node", "key": keys[1]}}},
	}
	full["multihop_offers"] = []any{Object{"entry": relayKeys[0][:16], "exit": relayKeys[1][:16], "predicted_ms": int64(12), "share": int64(1000)}}
	delta := Object{"base": int64(3), "version": int64(4), "upsert": []any{g.peer(2, "alpha"), g.peer(3, "beta")}, "remove": strs(testNode(4).String())}
	failure := Object{"code": "policy_denied", "message": "no", "hint": "ask"}

	add := func(tree any, wrap func([]byte) sample) {
		g.documents = append(g.documents, document{tree, wrap})
	}
	for _, tree := range []Object{small, full} {
		add(tree, plain("netmap"))
	}
	add(full, plain("netmap"))
	add(full, plain("netmap"))
	add(delta, plain("delta"))
	for _, tree := range []Object{
		{"id": int64(1), "result": Object{"a": int64(1)}}, {"id": int64(2), "error": failure},
		{"event": "netmap", "data": small}, {"event": "netmap_delta", "data": delta},
		{"event": "netmap_part", "data": Object{"version": int64(1), "index": int64(0), "count": int64(2), "data": "QUJD"}},
		{"event": "map_error", "data": failure}, {"event": "later", "data": Object{}},
	} {
		add(tree, plain("message"))
	}
	add(Object{"name": "me", "tags": strs("a"), "network": Object{"id": testNetwork.String(), "suffix": "x.y", "new": int64(1)},
		"expires_at": int64(5), "notice": " Update soon. ", "control_endpoints": strs("a.example.com:443", "1.2.3.4:5"), "extra": nil},
		plain("registration"))

	// Claims, join keys and discovery documents carry another document inside.
	claims := cloneTree(ticket).(Object)
	claims["aud"], claims["mh"], claims["cp"] = strs("default"), true, int64(3)
	add(claims, func(encoded []byte) sample {
		tree := cloneTree(small).(Object)
		tree["relay_ticket"].(Object)["payload"] = EncodeBase64(encoded)
		return sample{"netmap", encodeJSON(tree)}
	})
	for _, key := range []Object{
		{"u": "ctl.example.com:443", "k": testNode(7).String(), "s": "AAAAAAAAAAAAAAAAAAAAAA"},
		{"u": "ctl.example.com:443", "k": testNode(7).String(), "s": "AAAAAAAAAAAAAAAAAAAAAA", "m": strs("b:1", "[fd00::1]:2"),
			"n": testNode(8).String(), "g": EncodeBase64(lockGrant()), "a": EncodeBase64(make([]byte, 83))},
	} {
		add(key, func(encoded []byte) sample {
			return sample{"join_token", []byte(JoinTokenPrefix + EncodeBase64(encoded))}
		})
	}
	add(Object{"v": int64(1), "k": testNode(7).String(), "u": strs("ctl.example.com:443", "1.2.3.4:5")}, func(encoded []byte) sample {
		return sample{"discovery", encodeJSON(Object{"payload": EncodeBase64(encoded),
			"signature": EncodeBase64(ed25519.Sign(testKey(7), tagged("join-discovery/1", encoded)))})}
	})
}

func cloneTree(tree any) any {
	switch tree := tree.(type) {
	case Object:
		out := Object{}
		for name, value := range tree {
			out[name] = cloneTree(value)
		}
		return out
	case []any:
		out := make([]any, len(tree))
		for i, value := range tree {
			out[i] = cloneTree(value)
		}
		return out
	}
	return tree
}

func (g *generator) next() sample {
	if g.rand.Intn(2) == 0 {
		seed := g.seeds[g.rand.Intn(len(g.seeds))]
		return sample{seed.parser, g.mutateBytes(seed.data)}
	}
	d := g.documents[g.rand.Intn(len(g.documents))]
	tree := cloneTree(d.tree)
	for changes := 1 + g.rand.Intn(2); changes > 0; changes-- {
		tree = g.mutateTree(tree)
	}
	if _, ok := tree.(Object); !ok {
		tree = Object{"a": tree}
	}
	return d.wrap(encodeJSON(tree))
}

func (g *generator) mutateBytes(data []byte) []byte {
	out := append([]byte(nil), data...)
	for changes := 1 + g.rand.Intn(3); changes > 0; changes-- {
		if len(out) == 0 {
			return []byte{byte(g.rand.Intn(256))}
		}
		at := g.rand.Intn(len(out))
		switch g.rand.Intn(7) {
		case 0:
			out[at] ^= 1 << g.rand.Intn(8)
		case 1:
			out[at] = byte(g.rand.Intn(256))
		case 2:
			out = append(out[:at], out[at+1:]...)
		case 3:
			out = append(out[:at], append([]byte{byte(g.rand.Intn(256))}, out[at:]...)...)
		case 4:
			out = out[:at]
		case 5:
			out[at] = []byte{0, 1, 0x7f, 0x80, 0xff, '"', '\\', '.', '-'}[g.rand.Intn(9)]
		case 6:
			end := at + g.rand.Intn(min(len(out)-at, 40)+1)
			out = append(out[:end], out[at:]...)
		}
	}
	return out
}

func (g *generator) value() any {
	switch g.rand.Intn(6) {
	case 0:
		return nil
	case 1:
		return g.rand.Intn(2) == 0
	case 2:
		return []int64{0, 1, -1, 2, 3, 63, 255, 256, 1000, 1001, 65535, 65536, MaxSafeInt, MaxSafeInt + 1}[g.rand.Intn(14)]
	case 3:
		return []any{}
	case 4:
		return Object{}
	}
	return g.words[g.rand.Intn(len(g.words))]
}

// mutateTree changes one value somewhere in the tree.
func (g *generator) mutateTree(tree any) any {
	descend := g.rand.Intn(5) != 0
	switch tree := tree.(type) {
	case Object:
		members := names(tree)
		if len(members) == 0 {
			tree[g.words[g.rand.Intn(len(g.words))]] = g.value()
			return tree
		}
		name := members[g.rand.Intn(len(members))]
		if descend {
			tree[name] = g.mutateTree(tree[name])
			return tree
		}
		switch g.rand.Intn(4) {
		case 0:
			delete(tree, name)
		case 1:
			tree[name] = g.value()
		case 2:
			tree[g.words[g.rand.Intn(len(g.words))]] = g.value()
		case 3:
			tree[strings.ToUpper(name)] = tree[name]
			delete(tree, name)
		}
		return tree
	case []any:
		if len(tree) == 0 {
			return append(tree, g.value())
		}
		at := g.rand.Intn(len(tree))
		if descend {
			tree[at] = g.mutateTree(tree[at])
			return tree
		}
		switch g.rand.Intn(4) {
		case 0:
			return append(tree[:at], tree[at+1:]...)
		case 1:
			return append(tree, cloneTree(tree[at]))
		case 2:
			other := g.rand.Intn(len(tree))
			tree[at], tree[other] = tree[other], tree[at]
			return tree
		}
		for i := g.rand.Intn(20); i > 0; i-- {
			tree = append(tree, cloneTree(tree[at]))
		}
		return tree
	case string:
		if g.rand.Intn(3) == 0 {
			return g.words[g.rand.Intn(len(g.words))]
		}
		return strings.ToValidUTF8(string(g.mutateBytes([]byte(tree))), "?")
	}
	return g.value()
}

// This node never declares that it understands nodes of other networks, so the
// control plane sends it none. A map that names one anyway is refused as a
// whole: read without its mark, the peer would pass for one of this network.
func TestAMapWithANodeOfAnotherNetworkIsRefused(t *testing.T) {
	g := newGenerator(1)
	for _, shared := range []bool{false, true} {
		peer := g.peer(2, "alpha")
		if shared {
			peer["shared"] = true
		}
		delta := Object{"base": int64(3), "version": int64(4), "upsert": []any{peer}, "remove": []any{}}
		_, err := DecodeMessage(encodeJSON(Object{"event": "netmap_delta", "data": delta}))
		if refused := err != nil; refused != shared {
			t.Errorf("shared %v: refused %v", shared, refused)
		}
	}
}

func TestNodeIP6MatchesHashes(t *testing.T) {
	// The address is a hash of public values, so a wrong prefix or label would
	// make every peer of every map invalid.
	sum := sha256.Sum256(append([]byte("latchet overlay-ip6 network prefix v1"), testNetwork[:]...))
	ip := NodeIP6(testNetwork, testNode(1)).As16()
	if ip[0] != 0xfd || !bytes.Equal(ip[1:6], sum[:5]) {
		t.Fatalf("the address %x does not start with the network prefix", ip)
	}
}
