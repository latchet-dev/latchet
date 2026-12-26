package path

import (
	"encoding/binary"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"

	"golang.org/x/net/ipv4"
	"golang.org/x/sys/unix"
)

// socket sends and receives several packets per system call.
type socket struct {
	udp   *net.UDPConn
	batch *ipv4.PacketConn
	// single is set once the kernel or the network card refused segmentation.
	single atomic.Bool
}

func (s *socket) init(udp *net.UDPConn) {
	s.udp = udp
	s.batch = ipv4.NewPacketConn(udp)
}

// ReadBatch reads the packets that are waiting, in place. A slot whose packet
// was not for the engine comes back empty, which the engine skips.
func (c *Conn) ReadBatch(ms []ipv4.Message, flags int) (int, error) {
	for {
		packet, ok, err := c.takeInjected()
		if err != nil {
			return 0, err
		}
		if ok {
			ms[0].N = copy(ms[0].Buffers[0], packet.data)
			ms[0].NN, ms[0].Addr = 0, packet.addr
			return 1, nil
		}
		n, err := c.layer.socket.batch.ReadBatch(ms, flags)
		if err != nil {
			if err := c.resume(err); err != nil {
				return 0, err
			}
			continue
		}
		found := false
		for i := range ms[:n] {
			m := &ms[i]
			m.NN = 0
			source, ok := m.Addr.(*net.UDPAddr)
			if !ok {
				m.N = 0
				continue
			}
			data, addr := c.layer.route(m.Buffers[0][:m.N], source.AddrPort())
			m.N = len(data)
			if data != nil {
				m.Buffers[0], m.Addr = data, addr
				found = true
			}
		}
		if found {
			return n, nil
		}
	}
}

// segmentSize finds the segment size in the engine's control messages.
func segmentSize(oob []byte) int {
	for len(oob) > 0 {
		header, body, rest, err := unix.ParseOneSocketControlMessage(oob)
		if err != nil {
			return 0
		}
		if header.Level == unix.IPPROTO_UDP && header.Type == unix.UDP_SEGMENT && len(body) >= 2 {
			return int(binary.NativeEndian.Uint16(body))
		}
		oob = rest
	}
	return 0
}

func segmentMessage(size int) []byte {
	oob := make([]byte, unix.CmsgSpace(2))
	header := unix.CmsgLen(0)
	if wide := header == 16; wide {
		binary.NativeEndian.PutUint64(oob, uint64(unix.CmsgLen(2)))
	} else {
		binary.NativeEndian.PutUint32(oob, uint32(unix.CmsgLen(2)))
	}
	binary.NativeEndian.PutUint32(oob[header-8:], unix.IPPROTO_UDP)
	binary.NativeEndian.PutUint32(oob[header-4:], unix.UDP_SEGMENT)
	binary.NativeEndian.PutUint16(oob[header:], uint16(size))
	return oob
}

// write sends packets of one size. A refusal of segmentation is remembered and
// the packets go out one by one.
func (s *socket) write(data []byte, size int, to netip.AddrPort) error {
	if len(data) > size && !s.single.Load() {
		_, _, err := s.udp.WriteMsgUDPAddrPort(data, segmentMessage(size), to)
		if !errors.Is(err, unix.EIO) && !errors.Is(err, unix.EINVAL) {
			return err
		}
		s.single.Store(true)
	}
	return writeEach(s.udp, data, size, to)
}
