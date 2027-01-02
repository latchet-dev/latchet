// Package egress opens outgoing TCP connections, through a proxy when the
// environment names one.
package egress

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"
)

const (
	maxURL           = 2048
	maxNoProxyEntry  = 255
	maxNoProxy       = 64
	maxHeaderBlock   = 16 * 1024
	maxHeaders       = 64
	maxCredential    = 255
	socksVersion     = 5
	socksNoAuth      = 0
	socksPassword    = 2
	socksConnect     = 1
	socksDomain      = 3
	socksIPv4        = 1
	socksIPv6        = 4
	socksAuthVersion = 1
)

// Proxy is a proxy with the hosts that go around it. A nil Proxy connects
// directly.
type Proxy struct {
	socks    bool
	address  string
	auth     bool
	user     string
	password string
	bypass   []bypass
}

type bypass struct {
	all    bool
	name   string
	suffix bool
	port   uint16
	prefix netip.Prefix
}

func badURL(reason string) error { return fmt.Errorf("the proxy URL is not usable: %s", reason) }

// FromEnvironment reads the proxy variables. LATCHET_PROXY comes first, then
// HTTPS_PROXY and ALL_PROXY in upper or lower case.
func FromEnvironment() (*Proxy, error) {
	read := func(names ...string) string {
		for _, name := range names {
			if value := strings.TrimSpace(os.Getenv(name)); value != "" {
				return value
			}
		}
		return ""
	}
	url := read("LATCHET_PROXY", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy")
	if url == "" {
		return nil, nil
	}
	return Parse(url, read("NO_PROXY", "no_proxy"))
}

// Parse reads a proxy URL and a NO_PROXY list. Errors never repeat the URL,
// which may hold a password.
func Parse(url, noProxy string) (*Proxy, error) {
	if len(url) > maxURL {
		return nil, badURL("the proxy URL is too long")
	}
	scheme, rest, found := strings.Cut(url, "://")
	if !found {
		return nil, badURL("the proxy URL has no scheme")
	}
	p := &Proxy{}
	switch strings.ToLower(scheme) {
	case "http":
	case "socks5", "socks5h":
		p.socks = true
	case "https", "socks5s":
		return nil, badURL("a proxy reached over TLS is not supported; use http or socks5")
	default:
		return nil, badURL("the proxy scheme is not http or socks5")
	}
	if rest == "" || strings.ContainsFunc(rest, unicode.IsSpace) {
		return nil, badURL("the proxy address is empty or contains whitespace")
	}
	// A password may contain '@', so the address starts after the last one.
	if at := strings.LastIndexByte(rest, '@'); at >= 0 {
		p.auth = true
		p.user, p.password, _ = strings.Cut(rest[:at], ":")
		p.user, p.password = unescape(p.user), unescape(p.password)
		rest = rest[at+1:]
		if len(p.user) > maxCredential || len(p.password) > maxCredential {
			return nil, badURL("the proxy user name or password is too long")
		}
	}
	host, port, err := net.SplitHostPort(rest)
	number, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || portErr != nil || host == "" || number == 0 {
		return nil, badURL("the proxy address is not host:port")
	}
	p.address = net.JoinHostPort(host, port)
	for _, part := range strings.Split(noProxy, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		entry, err := parseBypass(part)
		if err != nil {
			return nil, err
		}
		if len(p.bypass) == maxNoProxy {
			return nil, badURL("the NO_PROXY list has too many entries")
		}
		p.bypass = append(p.bypass, entry)
	}
	return p, nil
}

// unescape decodes the %XX escapes of a user name or password, as curl does. A
// '%' that starts no escape stays, so a password written without escapes keeps
// working.
func unescape(text string) string {
	parts := strings.Split(text, "%")
	for i := 1; i < len(parts); i++ {
		if len(parts[i]) >= 2 {
			if b, err := hex.DecodeString(parts[i][:2]); err == nil {
				parts[i] = string(b) + parts[i][2:]
				continue
			}
		}
		parts[i] = "%" + parts[i]
	}
	return strings.Join(parts, "")
}

func parseBypass(text string) (bypass, error) {
	if len(text) > maxNoProxyEntry {
		return bypass{}, badURL("a NO_PROXY entry is too long")
	}
	if text == "*" {
		return bypass{all: true}, nil
	}
	if strings.Contains(text, "/") {
		prefix, err := netip.ParsePrefix(strings.NewReplacer("[", "", "]", "").Replace(text))
		if err != nil {
			return bypass{}, badURL("a NO_PROXY range is not address/prefix")
		}
		return bypass{prefix: prefix.Masked()}, nil
	}
	entry := bypass{}
	name := text
	if at := strings.LastIndexByte(text, ':'); at >= 0 && at+1 < len(text) && strings.Trim(text[at+1:], "0123456789") == "" {
		if _, err := netip.ParseAddr(text); err != nil {
			port, err := strconv.ParseUint(text[at+1:], 10, 16)
			if err != nil || port == 0 {
				return bypass{}, badURL("a NO_PROXY port is not a port number")
			}
			entry.port, name = uint16(port), text[:at]
		}
	}
	name = strings.ToLower(strings.TrimSuffix(strings.TrimPrefix(name, "["), "]"))
	if strings.ContainsAny(name, "[]") {
		return bypass{}, badURL("a NO_PROXY entry has an unbalanced bracket")
	}
	if rest, ok := strings.CutPrefix(name, "*."); ok {
		name, entry.suffix = rest, true
	} else if rest, ok := strings.CutPrefix(name, "."); ok {
		name, entry.suffix = rest, true
	}
	if name == "" {
		return bypass{}, badURL("a NO_PROXY entry has no host")
	}
	entry.name = name
	return entry, nil
}

func (p *Proxy) skips(host string, port uint16) bool {
	host = strings.ToLower(host)
	ip, ipErr := netip.ParseAddr(host)
	for _, entry := range p.bypass {
		switch {
		case entry.all:
			return true
		case entry.port != 0 && entry.port != port:
		case entry.prefix.IsValid():
			if ipErr == nil && entry.prefix.Contains(ip) {
				return true
			}
		case host == entry.name, entry.suffix && strings.HasSuffix(host, "."+entry.name):
			return true
		}
	}
	return false
}

// Dial connects to host:port. The context bounds the whole attempt.
func (p *Proxy) Dial(ctx context.Context, host string, port uint16) (net.Conn, error) {
	var dialer net.Dialer
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	if p == nil || p.skips(host, port) {
		return dialer.DialContext(ctx, "tcp", target)
	}
	if strings.ContainsFunc(host, func(c rune) bool { return unicode.IsControl(c) || unicode.IsSpace(c) }) || len(host) > 255 {
		return nil, badURL("the target host is not a host name")
	}
	conn, err := dialer.DialContext(ctx, "tcp", p.address)
	if err != nil {
		return nil, fmt.Errorf("the proxy could not be reached: %w", err)
	}
	// Cancelling the context must also end a proxy that never answers.
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Unix(1, 0)) })
	if p.socks {
		err = p.socksTunnel(conn, host, port)
	} else {
		err = p.httpTunnel(conn, target)
	}
	if !stop() && err == nil {
		err = ctx.Err()
	}
	if err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

// oneByte keeps a buffered reader from taking bytes that belong to the
// tunnel.
type oneByte struct{ io.Reader }

func (r oneByte) Read(p []byte) (int, error) {
	if len(p) > 1 {
		p = p[:1]
	}
	return r.Reader.Read(p)
}

func (p *Proxy) httpTunnel(conn net.Conn, target string) error {
	request := "CONNECT " + target + " HTTP/1.1\r\nHost: " + target + "\r\n"
	if p.auth {
		request += "Proxy-Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte(p.user+":"+p.password)) + "\r\n"
	}
	if _, err := io.WriteString(conn, request+"\r\n"); err != nil {
		return fmt.Errorf("the proxy handshake failed: %w", err)
	}
	reader := bufio.NewReaderSize(io.LimitReader(oneByte{conn}, maxHeaderBlock), maxHeaderBlock)
	line, err := reader.ReadString('\n')
	if err != nil {
		return errors.New("the proxy handshake failed: the proxy did not answer with HTTP")
	}
	status := strings.Fields(line)
	if len(status) < 2 || !strings.HasPrefix(status[0], "HTTP/1.") {
		return errors.New("the proxy handshake failed: the proxy did not answer with HTTP")
	}
	switch code := status[1]; {
	case code == "407":
		return errors.New("the proxy needs a user name and password, or refused the configured one")
	case len(code) != 3 || strings.Trim(code, "0123456789") != "":
		return errors.New("the proxy handshake failed: the status is not a number")
	case code != "200":
		return fmt.Errorf("the proxy refused the tunnel to %s (HTTP %s)", target, code)
	}
	for i := 0; i <= maxHeaders; i++ {
		line, err := reader.ReadString('\n')
		if err != nil {
			return errors.New("the proxy handshake failed: the header block did not end")
		}
		if strings.TrimRight(line, "\r\n") == "" {
			return nil
		}
	}
	return errors.New("the proxy handshake failed: too many headers")
}

func (p *Proxy) socksTunnel(conn net.Conn, host string, port uint16) error {
	failed := func(reason string) error { return errors.New("the proxy handshake failed: " + reason) }
	method := byte(socksNoAuth)
	if p.auth {
		method = socksPassword
	}
	if _, err := conn.Write([]byte{socksVersion, 1, method}); err != nil {
		return failed("the greeting could not be written")
	}
	var answer [4]byte
	if _, err := io.ReadFull(conn, answer[:2]); err != nil || answer[0] != socksVersion {
		return failed("the proxy did not answer with SOCKS5")
	}
	if answer[1] != method {
		return errors.New("the proxy needs a user name and password, or refused the configured one")
	}
	if p.auth {
		request := append([]byte{socksAuthVersion, byte(len(p.user))}, p.user...)
		request = append(append(request, byte(len(p.password))), p.password...)
		if _, err := conn.Write(request); err != nil {
			return failed("the login could not be written")
		}
		if _, err := io.ReadFull(conn, answer[:2]); err != nil {
			return failed("the login was not answered")
		}
		if answer[1] != 0 {
			return errors.New("the proxy needs a user name and password, or refused the configured one")
		}
	}
	request := []byte{socksVersion, socksConnect, 0}
	if ip, err := netip.ParseAddr(host); err == nil {
		kind := byte(socksIPv6)
		if ip = ip.Unmap(); ip.Is4() {
			kind = socksIPv4
		}
		request = append(append(request, kind), ip.AsSlice()...)
	} else {
		request = append(append(request, socksDomain, byte(len(host))), host...)
	}
	if _, err := conn.Write(append(request, byte(port>>8), byte(port))); err != nil {
		return failed("the request could not be written")
	}
	if _, err := io.ReadFull(conn, answer[:]); err != nil || answer[0] != socksVersion {
		return failed("the request was not answered")
	}
	if answer[1] != 0 {
		return fmt.Errorf("the proxy refused the tunnel (SOCKS5 reply %d)", answer[1])
	}
	size := 0
	switch answer[3] {
	case socksIPv4:
		size = 4
	case socksIPv6:
		size = 16
	case socksDomain:
		var length [1]byte
		if _, err := io.ReadFull(conn, length[:]); err != nil {
			return failed("the reply ended early")
		}
		size = int(length[0])
	default:
		return failed("the reply has an unknown address type")
	}
	if _, err := io.ReadFull(conn, make([]byte, size+2)); err != nil {
		return failed("the reply ended early")
	}
	return nil
}
