package control

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"strconv"
	"strings"
	"time"

	"latchet.dev/latchet/internal/egress"
	"latchet.dev/latchet/internal/wire"
)

const (
	maxResponseHeader = 16 * 1024
	maxResponseLines  = 64
	maxResponseBody   = 64 * 1024
	fetchTimeout      = 10 * time.Second
)

var (
	errIncomplete = errors.New("incomplete response")
	errTooLarge   = errors.New("response too large")
	errMalformed  = errors.New("malformed response")
)

type statusError int

func (e statusError) Error() string { return "answered HTTP " + strconv.Itoa(int(e)) }

// parseResponse reads a plain HTTP/1.1 answer. net/http would follow more of
// the protocol than this one request needs: compression, trailers, chunks.
func parseResponse(data []byte, complete bool) ([]byte, error) {
	end := bytes.Index(data[:min(len(data), maxResponseHeader)], []byte("\r\n\r\n"))
	if end < 0 {
		switch {
		case len(data) >= maxResponseHeader:
			return nil, errTooLarge
		case complete:
			return nil, errMalformed
		}
		return nil, errIncomplete
	}
	body := data[end+4:]
	lines := strings.Split(string(data[:end]), "\r\n")
	if len(lines)-1 > maxResponseLines {
		return nil, errTooLarge
	}
	for _, line := range lines {
		if strings.ContainsFunc(line, func(c rune) bool { return c < 0x20 && c != '\t' || c == 0x7f }) {
			return nil, errMalformed
		}
	}
	status := lines[0]
	if !strings.HasPrefix(status, "HTTP/1.1 ") && !strings.HasPrefix(status, "HTTP/1.0 ") {
		return nil, errMalformed
	}
	status = status[len("HTTP/1.1 "):]
	if len(status) < 3 || strings.Trim(status[:3], "0123456789") != "" || len(status) > 3 && status[3] != ' ' {
		return nil, errMalformed
	}
	if code, _ := strconv.Atoi(status[:3]); code != 200 {
		return nil, statusError(code)
	}
	length := -1
	for _, line := range lines[1:] {
		name, value, found := strings.Cut(line, ":")
		if !found || name == "" || strings.ContainsFunc(name, func(c rune) bool {
			return !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || strings.ContainsRune("!#$%&'*+-.^_`|~", c))
		}) {
			return nil, errMalformed
		}
		value = strings.Trim(value, " \t")
		if strings.EqualFold(name, "transfer-encoding") {
			return nil, errMalformed
		}
		if strings.EqualFold(name, "content-length") {
			if length >= 0 || value == "" || len(value) > 10 || strings.Trim(value, "0123456789") != "" {
				return nil, errMalformed
			}
			number, _ := strconv.ParseInt(value, 10, 64)
			if number > maxResponseBody {
				return nil, errTooLarge
			}
			length = int(number)
		}
	}
	switch {
	case length < 0 && len(body) > maxResponseBody:
		return nil, errTooLarge
	case length < 0 && !complete:
		return nil, errIncomplete
	case length < 0 || len(body) == length:
		return body, nil
	case len(body) < length && !complete:
		return nil, errIncomplete
	}
	return nil, errMalformed
}

// Discover downloads the discovery document a short join key points to and
// returns the full join key. The web server's certificate is not checked: the
// short key pins the server key that must have signed the document.
func Discover(ctx context.Context, key wire.ShortKey, proxy *egress.Proxy) (wire.JoinToken, error) {
	ctx, cancel := context.WithTimeout(ctx, fetchTimeout)
	defer cancel()
	body, err := fetch(ctx, key.Domain, proxy)
	if err != nil {
		return wire.JoinToken{}, err
	}
	token, err := key.Resolve(body)
	switch {
	case errors.Is(err, wire.ErrDiscoveryKey):
		return token, wire.Errorf(wire.CodeDiscoveryKeyMismatch,
			"The discovery document at %s names a server key that does not match the join key.", key.Domain)
	case errors.Is(err, wire.ErrDiscoverySignature):
		return token, wire.Errorf(wire.CodeDiscoverySignatureInvalid,
			"The discovery document at %s is not signed by its server key, so it was changed.", key.Domain)
	case err != nil:
		return token, wire.Errorf(wire.CodeDiscoveryInvalid,
			"The discovery document at %s is not a valid document.", key.Domain)
	}
	return token, nil
}

func fetch(ctx context.Context, domain string, proxy *egress.Proxy) ([]byte, error) {
	unreachable := func(what string) error {
		if ctx.Err() != nil {
			what = "did not answer within 10 seconds"
		}
		return wire.Errorf(wire.CodeDiscoveryUnreachable,
			"The discovery document at https://%s%s could not be downloaded: the host %s.", domain, wire.DiscoveryPath, what)
	}
	raw, err := proxy.Dial(ctx, domain, 443)
	if err != nil {
		return nil, unreachable("could not be reached: " + err.Error())
	}
	defer raw.Close()
	conn := tls.Client(raw, &tls.Config{ServerName: domain, MinVersion: tls.VersionTLS13, InsecureSkipVerify: true})
	if err := conn.HandshakeContext(ctx); err != nil {
		return nil, unreachable("failed the TLS handshake: " + err.Error())
	}
	deadline, _ := ctx.Deadline()
	conn.SetDeadline(deadline)
	request := "GET " + wire.DiscoveryPath + " HTTP/1.1\r\nHost: " + domain +
		"\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
	if _, err := io.WriteString(conn, request); err != nil {
		return nil, unreachable("refused the request: " + err.Error())
	}
	var data []byte
	chunk := make([]byte, 4096)
	for {
		count, err := conn.Read(chunk)
		data = append(data, chunk[:count]...)
		// A server that closes without saying so in TLS is common for plain file
		// hosts. A shortened document never verifies.
		complete := errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF)
		if err != nil && !complete {
			return nil, unreachable("broke off the answer: " + err.Error())
		}
		body, err := parseResponse(data, complete)
		if err == nil {
			return body, nil
		}
		if len(data) > maxResponseHeader+maxResponseBody {
			err = errTooLarge
		}
		var status statusError
		switch {
		case errors.Is(err, errIncomplete) && !complete:
		case errors.Is(err, errTooLarge):
			return nil, wire.Errorf(wire.CodeDiscoveryTooLarge,
				"The answer from %s is larger than %d bytes of headers or %d bytes of body.", domain, maxResponseHeader, maxResponseBody)
		case errors.As(err, &status):
			return nil, unreachable(status.Error())
		default:
			return nil, wire.Errorf(wire.CodeDiscoveryInvalid, "The answer from %s is not a plain HTTP/1.1 response.", domain)
		}
	}
}
