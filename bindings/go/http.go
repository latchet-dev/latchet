package latchet

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strconv"
)

// HTTPClient returns an http.Client whose requests are dialled through the
// node.
//
// The URL host is a member name, a suffixed name, a node id or an overlay
// address, and the port is a port that member published:
//
//	response, err := node.HTTPClient().Get("http://db.latchet.internal:8080/")
//
// The client uses ordinary HTTP over the network connection; TLS works the same
// way when the service speaks it.
func (n *Node) HTTPClient() *http.Client {
	return &http.Client{Transport: n.HTTPTransport()}
}

// HTTPTransport returns an http.Transport that dials through the node.
//
// Use it when a library needs a transport rather than a client, or when the
// client needs its own timeouts and redirect policy.
func (n *Node) HTTPTransport() *http.Transport {
	return &http.Transport{
		// A host side proxy must not see this traffic: the network itself
		// selects the path and the relay, and plaintext never leaves the
		// encrypted stream.
		Proxy: nil,
		DialContext: func(ctx context.Context, _, address string) (net.Conn, error) {
			host, portText, err := net.SplitHostPort(address)
			if err != nil {
				return nil, fmt.Errorf("latchet: %q is not a member:port address: %w", address, err)
			}
			port, err := strconv.ParseUint(portText, 10, 16)
			if err != nil || port == 0 {
				return nil, fmt.Errorf("latchet: %q is not a usable port", portText)
			}
			return n.Dial(ctx, host, uint16(port))
		},
	}
}
