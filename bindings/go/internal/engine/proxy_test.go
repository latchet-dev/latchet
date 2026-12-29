package engine

import (
	"bytes"
	"encoding/base64"
	"errors"
	"io"
	"strings"
	"testing"

	"latchet.dev/latchet/internal/wire"
)

const testToken = "0123456789abcdef0123456789abcdef"

func connectHead(target, credentials string) string {
	head := "CONNECT " + target + " HTTP/1.1\r\nHost: x\r\n"
	if credentials != "" {
		head += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(credentials)) + "\r\n"
	}
	return head + "\r\n"
}

func TestProxyRequests(t *testing.T) {
	good := testToken + ":" + testToken
	for _, test := range []struct {
		name, head, host string
		port             uint16
		answer           string
	}{
		{"with credentials", connectHead("api:8000", good), "api", 8000, ""},
		{"with a user name only", connectHead("api.latchet.internal:1", testToken+":"), "api.latchet.internal", 1, ""},
		{"without credentials", connectHead("api:8000", ""), "", 0, "407"},
		{"with a wrong password", connectHead("api:8000", testToken+":x"), "", 0, "407"},
		{"with a prefix of the token", connectHead("api:8000", testToken[:31]+":"), "", 0, "407"},
		{"without a port", connectHead("api", good), "", 0, "400"},
		{"for port zero", connectHead("api:0", good), "", 0, "400"},
		{"for a large port", connectHead("api:65536", good), "", 0, "400"},
		{"for an IPv6 address", connectHead("[::1]:80", good), "", 0, "400"},
		{"for a long name", connectHead(strings.Repeat("a", 254)+":80", good), "", 0, "400"},
		{"with another method", "GET http://api/ HTTP/1.1\r\n\r\n", "", 0, "405"},
		{"with another protocol", "CONNECT api:80 FTP/1\r\n\r\n", "", 0, "400"},
	} {
		host, port, err := parseConnect([]byte(test.head), testToken)
		var refused refusedClient
		errors.As(err, &refused)
		if host != test.host || port != test.port || (test.answer == "") != (err == nil) || !strings.Contains(string(refused), test.answer) {
			t.Errorf("a request %s: %q %d %q", test.name, host, port, string(refused))
		}
	}
}

func FuzzProxyHead(f *testing.F) {
	f.Add([]byte(connectHead("api:8000", testToken+":"+testToken) + "rest"))
	f.Add([]byte(strings.Replace(connectHead("api:8000", testToken+":"+testToken), "Authorization", "AuthorIzation", 1)))
	f.Add([]byte(connectHead("api:8000", "")))
	f.Add(bytes.Repeat([]byte("a"), proxyHeader+10))
	f.Fuzz(func(t *testing.T, data []byte) {
		if len(data) == 0 {
			return
		}
		head, rest, err := readHead(bytes.NewReader(data[1:]), data[0])
		if err != nil {
			return
		}
		if len(head) > proxyHeader || !bytes.HasPrefix(data, append(bytes.Clone(head), rest...)) {
			t.Fatalf("%q was split into %q and %q", data, head, rest)
		}
		host, port, err := parseConnect(head, testToken)
		if err == nil && (host == "" || len(host) > maxTargetName || port == 0 || !bytes.Contains(bytes.ToLower(head), []byte("authorization"))) {
			t.Fatalf("%q was accepted as %q %d", head, host, port)
		}
	})
}

func FuzzLocalAddress(f *testing.F) {
	for _, text := range []string{"127.0.0.1:80", "[::1]:80", "web.svc:80", "-a:1", "1.2.3:4", ":80", "a:0"} {
		f.Add(text)
	}
	f.Fuzz(func(t *testing.T, text string) {
		address, err := parseLocal(text)
		if err == nil && (len(address) > maxTargetName+7 || strings.ContainsAny(address, " \r\n\x00/@")) {
			t.Fatalf("%q was accepted", address)
		}
	})
}

func TestResolve(t *testing.T) {
	self, alpha, beta := wire.NodeID{1}, wire.NodeID{2}, wire.NodeID{3}
	netmap := &wire.Netmap{Suffix: "latchet.internal", Self: self, SelfName: "me", Peers: []wire.Peer{{Key: alpha, Name: "alpha"}, {Key: beta, Name: "beta"}}}
	for target, want := range map[string]wire.NodeID{"alpha": alpha, "ALPHA.latchet.internal.": alpha, "beta": beta, "me": self} {
		keys, _, err := resolve(netmap, nil, target)
		if err != nil || len(keys) != 1 || keys[0] != want {
			t.Errorf("%s: %v, %v", target, keys, err)
		}
	}
	for target, code := range map[string]string{
		"gamma": wire.CodeNotFound, "alpha.example.com": wire.CodeInvalidName, "": wire.CodeInvalidName,
		strings.Repeat("a", 300): wire.CodeInvalidName, wire.NodeID{9}.String(): wire.CodeNotFound,
	} {
		if _, _, err := resolve(netmap, nil, target); err == nil || err.Code != code {
			t.Errorf("%.20s: %v, want %s", target, err, code)
		}
	}
}

func TestReadHeadStopsAtTheLimit(t *testing.T) {
	endless := io.MultiReader(strings.NewReader("ONNECT "), neverEnding{})
	if _, _, err := readHead(endless, 'C'); err == nil {
		t.Fatal("a head without an end was accepted")
	}
}

type neverEnding struct{}

func (neverEnding) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 'a'
	}
	return len(p), nil
}

func TestADialToAnOfflinePeerNamesItAndAnOnlineNamesake(t *testing.T) {
	netmap := &wire.Netmap{Peers: []wire.Peer{
		{Key: wire.NodeID{1}, Name: "api"}, {Key: wire.NodeID{2}, Name: "api-2", Online: true},
		{Key: wire.NodeID{3}, Name: "api-db", Online: true},
	}}
	err := offlinePeer(netmap, wire.NodeID{1})
	if err == nil || err.Code != wire.CodePeerUnreachable || !strings.HasPrefix(err.Message, "api is offline") || !strings.Contains(err.Message, "api-2 is online") {
		t.Fatalf("%v", err)
	}
	for _, key := range []wire.NodeID{{2}, {7}} {
		if err := offlinePeer(netmap, key); err != nil {
			t.Errorf("%v", err)
		}
	}
	netmap.Peers[1].Online = false
	if err := offlinePeer(netmap, wire.NodeID{1}); strings.Contains(err.Message, "api-") {
		t.Errorf("%v", err)
	}
}

func TestARegisteredNodeThatCannotReachTheServerIsToldTheAddress(t *testing.T) {
	n := &Node{known: true, endpoints: []wire.Endpoint{{Host: "s.example", Port: 7300}}}
	if err := n.startupTimedOut(""); !strings.Contains(err.Message, "s.example:7300") || strings.Contains(err.Hint, "join key") {
		t.Fatalf("%v", err)
	}
}
