package path

import (
	"bytes"
	"encoding/binary"
	"testing"

	"latchet.dev/latchet/internal/wire"
)

func framed(message []byte) []byte {
	return append(binary.BigEndian.AppendUint16(nil, uint16(len(message))), message...)
}

func TestRelayMessageOverTCP(t *testing.T) {
	// A keepalive answer: its type, the nonce it repeats and this node's address.
	good := append(append([]byte{0x2a}, make([]byte, 16)...), 4, 192, 0, 2, 1, 0, 80)
	m, err := readRelayMessage(bytes.NewReader(framed(good)))
	if _, ok := m.(wire.KeepaliveAck); err != nil || !ok {
		t.Fatalf("a valid message: %v, %v", m, err)
	}
	for name, data := range map[string][]byte{
		"empty message": framed(nil),
		"too long":      framed(make([]byte, wire.MaxRelayTCPMessage+1)),
		"cut length":    {0},
		"cut message":   framed(good)[:len(good)],
	} {
		if m, err := readRelayMessage(bytes.NewReader(data)); err == nil {
			t.Errorf("%s: accepted as %T", name, m)
		}
	}
}

func FuzzRelayMessageOverTCP(f *testing.F) {
	f.Add(framed(append(append([]byte{0x2a}, make([]byte, 16)...), 4, 192, 0, 2, 1, 0, 80)))
	f.Add([]byte{0xff, 0xff, 1})
	f.Fuzz(func(t *testing.T, data []byte) {
		in := bytes.NewReader(data)
		for {
			if _, err := readRelayMessage(in); err != nil {
				return
			}
		}
	})
}
