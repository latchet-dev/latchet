//go:build !linux

package path

import (
	"net"
	"net/netip"

	"golang.org/x/net/ipv4"
)

type socket struct{ udp *net.UDPConn }

func (s *socket) init(udp *net.UDPConn) { s.udp = udp }

func segmentSize([]byte) int { return 0 }

func (s *socket) write(data []byte, size int, to netip.AddrPort) error {
	return writeEach(s.udp, data, size, to)
}

// ReadBatch reads one packet. Without it the engine would read the socket
// itself and miss the layer.
func (c *Conn) ReadBatch(ms []ipv4.Message, _ int) (int, error) {
	n, addr, err := c.ReadFrom(ms[0].Buffers[0])
	if err != nil {
		return 0, err
	}
	ms[0].N, ms[0].NN, ms[0].Addr = n, 0, addr
	return 1, nil
}
