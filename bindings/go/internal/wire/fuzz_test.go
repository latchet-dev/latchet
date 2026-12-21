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
