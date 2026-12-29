package wire

import "testing"

var parsers = []string{
	"json", "join_token", "short_key", "discovery", "endpoint", "via_target", "netmap", "delta", "message",
	"registration", "relay", "relay_tcp", "ping", "pong", "callme", "stream_header", "flow_reply", "udp_datagram",
	"varint",
}

// FuzzParsers feeds every parser of untrusted input. An accepted input must
// also survive being described, which walks all of the decoded value.
func FuzzParsers(f *testing.F) {
	index := map[string]uint8{}
	for i, parser := range parsers {
		index[parser] = uint8(i)
	}
	for _, seed := range newGenerator(1).seeds {
		f.Add(index[seed.parser], seed.data)
	}
	f.Fuzz(func(t *testing.T, parser uint8, data []byte) {
		describe(parsers[int(parser)%len(parsers)], data)
		if size := HeaderSize(data); size > 2+255+2 {
			t.Fatalf("a stream header of %d bytes", size)
		}
	})
}

func FuzzLockDecoders(f *testing.F) {
	f.Add([]byte(GrantTypePrefix))
	f.Add([]byte(MemberTypePrefix))
	f.Add([]byte(PolicyTypePrefix))
	f.Fuzz(func(t *testing.T, data []byte) {
		if g, sig, err := DecodeSignedGrant(data); err == nil {
			if re := g.EncodeSigned(sig); len(re) != len(data) {
				t.Fatalf("grant round-trip length mismatch: %d vs %d", len(re), len(data))
			}
		}
		if m, sig, err := DecodeSignedMember(data); err == nil {
			if re := m.EncodeSigned(sig); len(re) != len(data) {
				t.Fatalf("member round-trip length mismatch: %d vs %d", len(re), len(data))
			}
		}
		if p, sig, err := DecodeSignedPolicy(data); err == nil {
			if re, err := p.EncodeSigned(sig); err != nil || len(re) != len(data) {
				t.Fatalf("policy round-trip mismatch: err=%v len=%d vs %d", err, len(re), len(data))
			}
		}
	})
}

func FuzzPolicyDocument(f *testing.F) {
	f.Add([]byte(`{"rules":[{"src":["*"],"dst":["*"],"ports":["*"]}]}`))
	f.Add([]byte(`{"rules":[],"routes":[],"endpoints":[],"tests":[]}`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParsePolicyDocument(data)
	})
}
