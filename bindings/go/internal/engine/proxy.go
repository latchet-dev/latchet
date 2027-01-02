package engine

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"latchet.dev/latchet/internal/session"
	"latchet.dev/latchet/internal/wire"
)

const (
	proxyTunnels = 1024
	proxyHeader  = 8 << 10
	// Longer than a dial may take, so a dial that fails is answered with its
	// own reason.
	proxyHandshake = 12 * time.Second
	proxyDrain     = 64 << 10
	proxyDrainTime = time.Second
	tokenBytes     = 16

	socksVersion  = 5
	socksUserPass = 2
)

// Proxy opens a loopback proxy that speaks HTTP CONNECT and SOCKS5. The
// credentials in its addresses keep other local programs out.
func (n *Node) Proxy() (closer io.Closer, httpURL, socksURL string, failure *wire.Error) {
	secret := make([]byte, tokenBytes)
	rand.Read(secret)
	token := hex.EncodeToString(secret)
	listener, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return nil, "", "", wire.Errorf(wire.CodeIoError, "Could not bind the loopback proxy: %v.", err)
	}
	l, failure := n.serveLocal(listener, proxyTunnels, func(client *net.TCPConn, stop func() bool) { n.serveProxy(client, token, stop) })
	if failure != nil {
		return nil, "", "", failure
	}
	// The token is both the user name and the password: every client can send
	// that, and none sends a token in the path.
	address := fmt.Sprintf("%s:%s@%s", token, token, listener.Addr())
	return l, "http://" + address, "socks5h://" + address, nil
}

// refusedClient is an answer to a client the proxy does not serve.
type refusedClient []byte

func (refusedClient) Error() string { return "the proxy refused the client" }

func httpAnswer(status int, reason string) refusedClient {
	return refusedClient(fmt.Sprintf("HTTP/1.1 %d %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", status, reason))
}

func socksAnswer(status byte) refusedClient {
	return refusedClient{socksVersion, status, 0, 1, 0, 0, 0, 0, 0, 0}
}

func (n *Node) serveProxy(client *net.TCPConn, token string, stop func() bool) {
	_ = client.SetDeadline(time.Now().Add(proxyHandshake))
	remote, leftover, err := n.openTunnel(client, token)
	if err != nil {
		var refused refusedClient
		if timeout, ok := err.(net.Error); ok && timeout.Timeout() {
			refused = httpAnswer(504, "Gateway Timeout")
		} else if !errors.As(err, &refused) {
			return
		}
		_ = client.SetDeadline(time.Now().Add(proxyDrainTime))
		if _, err := client.Write(refused); err == nil {
			_ = client.CloseWrite()
			// Closing with unread input would discard the answer.
			_, _ = io.CopyN(io.Discard, client, proxyDrain)
		}
		return
	}
	_ = client.SetDeadline(time.Time{})
	if len(leftover) > 0 {
		if _, err := remote.Write(leftover); err != nil {
			closeSide(remote, false)
			closeSide(client, false)
			return
		}
	}
	if stop() {
		n.splice(client, remote, 0)
	} else {
		// It has the first bytes, and the rest is not coming.
		closeSide(remote, false)
	}
}

func (n *Node) openTunnel(client *net.TCPConn, token string) (*session.Stream, []byte, error) {
	var first [1]byte
	if _, err := io.ReadFull(client, first[:]); err != nil {
		return nil, nil, err
	}
	switch c := first[0]; {
	case c == socksVersion:
		stream, err := n.openSocks(client, token)
		return stream, nil, err
	case c|0x20 >= 'a' && c|0x20 <= 'z':
		return n.openHTTP(client, c, token)
	}
	return nil, nil, io.ErrUnexpectedEOF
}

func (n *Node) openHTTP(client *net.TCPConn, first byte, token string) (*session.Stream, []byte, error) {
	head, leftover, err := readHead(client, first)
	if err != nil {
		return nil, nil, err
	}
	host, port, err := parseConnect(head, token)
	if err != nil {
		return nil, nil, err
	}
	stream, failure := n.dialAny(n.ctx, host, port)
	if failure != nil {
		return nil, nil, httpRefusal(failure.Code)
	}
	if _, err := client.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
		stream.Close()
		return nil, nil, err
	}
	return stream, leftover, nil
}

func httpRefusal(code string) refusedClient {
	switch code {
	case wire.CodePolicyDenied:
		return httpAnswer(403, "Forbidden")
	case wire.CodePeerUnreachable:
		return httpAnswer(502, "Peer Unreachable")
	case wire.CodePortNotPublished:
		return httpAnswer(502, "Port Not Published")
	case wire.CodeTimeout:
		return httpAnswer(504, "Gateway Timeout")
	case wire.CodeNotFound:
		return httpAnswer(404, "Not Found")
	case wire.CodeInvalidName, wire.CodeInvalidArgument:
		return httpAnswer(400, "Bad Request")
	}
	return httpAnswer(502, "Bad Gateway")
}

// readHead reads up to the end of the request head and returns what came after
// it.
func readHead(r io.Reader, first byte) (head, rest []byte, err error) {
	buffer := append(make([]byte, 0, 512), first)
	chunk := make([]byte, 512)
	for {
		if end := bytes.Index(buffer, []byte("\r\n\r\n")); end >= 0 && end+4 <= proxyHeader {
			return buffer[:end+4], buffer[end+4:], nil
		} else if end >= 0 || len(buffer) >= proxyHeader {
			return nil, nil, httpAnswer(431, "Request Header Fields Too Large")
		}
		count, err := r.Read(chunk)
		if errors.Is(err, io.EOF) {
			return nil, nil, httpAnswer(400, "Bad Request")
		}
		if err != nil {
			return nil, nil, err
		}
		buffer = append(buffer, chunk[:count]...)
	}
}

// parseConnect reads a CONNECT request and checks its credentials.
func parseConnect(head []byte, token string) (host string, port uint16, err error) {
	lines := strings.Split(string(head), "\r\n")
	request := strings.Split(lines[0], " ")
	if len(request) != 3 || !strings.HasPrefix(request[2], "HTTP/1.") {
		return "", 0, httpAnswer(400, "Bad Request")
	}
	if request[0] != "CONNECT" {
		return "", 0, httpAnswer(405, "Method Not Allowed")
	}
	at := strings.LastIndexByte(request[1], ':')
	if at <= 0 || at > maxTargetName || request[1][0] == '[' {
		return "", 0, httpAnswer(400, "Bad Request")
	}
	number, bad := strconv.ParseUint(request[1][at+1:], 10, 16)
	if bad != nil || number == 0 {
		return "", 0, httpAnswer(400, "Bad Request")
	}
	authorized := false
	for _, line := range lines[1:] {
		if line == "" {
			break
		}
		name, value, found := strings.Cut(line, ":")
		if found && strings.EqualFold(name, "proxy-authorization") && basicMatches(strings.TrimSpace(value), token) {
			authorized = true
		}
	}
	if !authorized {
		return "", 0, refusedClient("HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"latchet\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
	}
	return request[1][:at], uint16(number), nil
}

func basicMatches(header, token string) bool {
	scheme, encoded, _ := strings.Cut(header, " ")
	decoded, err := base64.StdEncoding.DecodeString(strings.TrimSpace(encoded))
	if err != nil || !strings.EqualFold(scheme, "basic") {
		return false
	}
	user, password, _ := bytes.Cut(decoded, []byte(":"))
	return credentialsMatch(user, password, token)
}

// credentialsMatch takes an empty password too: some clients only send a name.
func credentialsMatch(user, password []byte, token string) bool {
	return subtle.ConstantTimeCompare(user, []byte(token)) == 1 &&
		(len(password) == 0 || subtle.ConstantTimeCompare(password, []byte(token)) == 1)
}

// openSocks serves a SOCKS5 client whose version byte has been read.
func (n *Node) openSocks(client *net.TCPConn, token string) (*session.Stream, error) {
	field := func(size int) ([]byte, error) {
		data := make([]byte, size)
		_, err := io.ReadFull(client, data)
		return data, err
	}
	sized := func() ([]byte, error) {
		size, err := field(1)
		if err != nil {
			return nil, err
		}
		return field(int(size[0]))
	}
	methods, err := sized()
	if err != nil {
		return nil, err
	}
	if !bytes.Contains(methods, []byte{socksUserPass}) {
		return nil, refusedClient{socksVersion, 0xff}
	}
	if _, err := client.Write([]byte{socksVersion, socksUserPass}); err != nil {
		return nil, err
	}
	version, err := field(1)
	if err != nil {
		return nil, err
	}
	if version[0] != 1 {
		return nil, refusedClient{1, 1}
	}
	user, err := sized()
	if err != nil {
		return nil, err
	}
	password, err := sized()
	if err != nil {
		return nil, err
	}
	if !credentialsMatch(user, password, token) {
		return nil, refusedClient{1, 1}
	}
	if _, err := client.Write([]byte{1, 0}); err != nil {
		return nil, err
	}
	request, err := field(4)
	if err != nil {
		return nil, err
	}
	switch {
	case request[0] != socksVersion:
		return nil, socksAnswer(0x01)
	case request[1] != 1:
		return nil, socksAnswer(0x07)
	}
	var host string
	switch request[3] {
	case 1:
		address, err := field(4)
		if err != nil {
			return nil, err
		}
		host = netip.AddrFrom4([4]byte(address)).String()
	case 3:
		name, err := sized()
		if err != nil {
			return nil, err
		}
		if len(name) == 0 {
			return nil, socksAnswer(0x01)
		}
		host = string(name)
	default:
		return nil, socksAnswer(0x08)
	}
	port, err := field(2)
	if err != nil {
		return nil, err
	}
	stream, failure := n.dialAny(n.ctx, host, binary.BigEndian.Uint16(port))
	if failure != nil {
		return nil, socksRefusal(failure.Code)
	}
	if _, err := client.Write(socksAnswer(0)); err != nil {
		stream.Close()
		return nil, err
	}
	return stream, nil
}

func socksRefusal(code string) refusedClient {
	switch code {
	case wire.CodePolicyDenied:
		return socksAnswer(0x02)
	case wire.CodePeerUnreachable:
		return socksAnswer(0x04)
	case wire.CodePortNotPublished:
		return socksAnswer(0x05)
	case wire.CodeTimeout:
		return socksAnswer(0x06)
	}
	return socksAnswer(0x01)
}
