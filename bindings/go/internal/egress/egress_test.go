package egress

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

func TestParse(t *testing.T) {
	for _, url := range []string{
		"", "proxy:3128", "http://", "https://proxy:3128", "ftp://proxy:21", "http://proxy", "http://proxy:0",
		"http://proxy:70000", "http://pro xy:1", "http://" + strings.Repeat("u", 256) + "@proxy:1",
		"http://" + strings.Repeat("x", maxURL),
	} {
		if _, err := Parse(url, ""); err == nil {
			t.Errorf("%.40q was accepted", url)
		}
	}
	_, err := Parse("https://user:hunter@proxy:3128", "")
	if err == nil || strings.Contains(err.Error(), "hunter") {
		t.Errorf("the error repeats the password: %v", err)
	}
	p, err := Parse("socks5h://user:p@ss:word@[2001:db8::1]:1080", "")
	if err != nil || !p.socks || p.user != "user" || p.password != "p@ss:word" || p.address != "[2001:db8::1]:1080" {
		t.Fatalf("%+v, %v", p, err)
	}
}

func TestEscapedCredentials(t *testing.T) {
	p, err := Parse("http://CORP%5Cuser:p%40ss%%4z@@proxy:3128", "")
	if err != nil || p.user != `CORP\user` || p.password != "p@ss%%4z@" {
		t.Fatalf("%+v, %v", p, err)
	}
	if p, err = Parse("http://"+strings.Repeat("%41", 255)+"@proxy:3128", ""); err != nil || len(p.user) != 255 {
		t.Fatalf("%+v, %v", p, err)
	}
}

func TestBypass(t *testing.T) {
	p, err := Parse("http://proxy:3128", "exact.test, .suffix.test,*.star.test,192.0.2.0/24,[2001:db8::]/32,port.test:8443,::1")
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		host string
		port uint16
		want bool
	}{
		{"exact.test", 1, true}, {"EXACT.test", 1, true}, {"sub.exact.test", 1, false}, {"notexact.test", 1, false},
		{"a.suffix.test", 1, true}, {"a.star.test", 1, true}, {"evilstar.test", 1, false},
		{"192.0.2.9", 1, true}, {"192.0.3.9", 1, false}, {"2001:db8::9", 1, true}, {"::1", 1, true},
		{"port.test", 8443, true}, {"port.test", 443, false},
	} {
		if got := p.skips(c.host, c.port); got != c.want {
			t.Errorf("%s:%d: bypassed %v", c.host, c.port, got)
		}
	}
}

// echoed sends bytes through a tunnel and expects them back.
func echoed(t *testing.T, proxyURL string, target net.Addr) {
	t.Helper()
	p, err := Parse(proxyURL, "")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := p.Dial(ctx, "127.0.0.1", uint16(target.(*net.TCPAddr).Port))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	io.WriteString(conn, "hello")
	answer := make([]byte, 5)
	if _, err := io.ReadFull(conn, answer); err != nil || string(answer) != "hello" {
		t.Fatalf("%q, %v", answer, err)
	}
}

func listen(t *testing.T, serve func(net.Conn)) net.Addr {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				serve(conn)
			}()
		}
	}()
	return l.Addr()
}

func join(a, b net.Conn) {
	go func() { io.Copy(a, b); a.Close() }()
	io.Copy(b, a)
}

func TestTunnels(t *testing.T) {
	echo := listen(t, func(conn net.Conn) { io.Copy(conn, conn) })
	http := listen(t, func(conn net.Conn) {
		request, err := http.ReadRequest(bufio.NewReader(conn))
		if err != nil || request.Method != "CONNECT" || request.Header.Get("Proxy-Authorization") != "Basic dXNlcjpwYXNz" {
			io.WriteString(conn, "HTTP/1.1 407 No\r\n\r\n")
			return
		}
		backend, err := net.Dial("tcp", request.Host)
		if err != nil {
			return
		}
		io.WriteString(conn, "HTTP/1.1 200 OK\r\nVia: test\r\n\r\n")
		join(conn, backend)
	})
	socks := listen(t, func(conn net.Conn) {
		read := func(n int) []byte { b := make([]byte, n); io.ReadFull(conn, b); return b }
		if string(read(3)) != "\x05\x01\x02" {
			return
		}
		conn.Write([]byte{5, 2})
		if string(read(11)) != "\x01\x04user\x04pass" {
			conn.Write([]byte{1, 1})
			return
		}
		conn.Write([]byte{1, 0})
		request := read(10)
		if string(request[:4]) != "\x05\x01\x00\x01" {
			return
		}
		backend, err := net.DialTCP("tcp", nil, &net.TCPAddr{IP: request[4:8], Port: int(request[8])<<8 | int(request[9])})
		if err != nil {
			return
		}
		conn.Write([]byte{5, 0, 0, 3, 4, 'h', 'o', 's', 't', 0, 1})
		join(conn, backend)
	})
	echoed(t, "http://user:pass@"+http.String(), echo)
	echoed(t, "socks5://user:pass@"+socks.String(), echo)
	for _, url := range []string{"http://" + http.String(), "socks5://user:nope@" + socks.String(), "socks5://" + socks.String()} {
		p, _ := Parse(url, "")
		if conn, err := p.Dial(context.Background(), "127.0.0.1", 9); err == nil {
			conn.Close()
			t.Errorf("%s: a refused login opened a tunnel", url)
		}
	}
}

func TestSilentProxyEndsWithTheContext(t *testing.T) {
	silent := listen(t, func(conn net.Conn) { io.Copy(io.Discard, conn) })
	for _, scheme := range []string{"http", "socks5"} {
		p, _ := Parse(scheme+"://"+silent.String(), "")
		ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
		started := time.Now()
		if _, err := p.Dial(ctx, "host.test", 443); err == nil || time.Since(started) > 3*time.Second {
			t.Errorf("%s: %v after %v", scheme, err, time.Since(started))
		}
		cancel()
	}
}

// scripted is a proxy that has already said everything it will say.
type scripted struct {
	net.Conn
	answer io.Reader
	read   int
}

func (s *scripted) Write(p []byte) (int, error) { return len(p), nil }
func (s *scripted) Read(p []byte) (int, error) {
	n, err := s.answer.Read(p)
	s.read += n
	return n, err
}

func FuzzProxyAnswer(f *testing.F) {
	for _, seed := range []string{
		"HTTP/1.1 200 OK\r\n\r\nrest", "HTTP/1.1 407 No\r\n\r\n", "HTTP/1.0 200\r\nA: b\r\n\r\n",
		"\x05\x00\x05\x00\x00\x01\x7f\x00\x00\x01\x00\x50rest", "\x05\x02\x01\x00\x05\x00\x00\x03\x04host\x00\x50",
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, p := range []*Proxy{{}, {socks: true}, {socks: true, auth: true, user: "u", password: "p"}} {
			conn := &scripted{answer: strings.NewReader(string(data))}
			if p.socks {
				_ = p.socksTunnel(conn, "host.test", 443)
				if conn.read > 4+4+1+255+2 {
					t.Fatalf("a SOCKS answer of %d bytes was read", conn.read)
				}
				continue
			}
			err := p.httpTunnel(conn, "host.test:443")
			if conn.read > maxHeaderBlock {
				t.Fatalf("an HTTP answer of %d bytes was read", conn.read)
			}
			if err == nil && !strings.HasSuffix(string(data[:conn.read]), "\n") {
				t.Fatal("bytes of the tunnel were read as headers")
			}
		}
	})
}
