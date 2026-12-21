//go:build latchet_packet && (!cgo || latchet_purego || !(linux || darwin) || !(amd64 || arm64 || riscv64))

package latchet

// PacketWriter receives one outbound IP packet. The slice is only valid during
// the call. Return false when the packet could not be taken.
type PacketWriter func(packet []byte) bool

// PacketInterface is the packet stack attached to a node, for a program that
// owns the virtual network interface itself. Packet mode needs the native
// library, so a build in pure Go never returns one.
type PacketInterface struct{ handle uint64 }

func noPackets() *Error {
	return &Error{
		Status:  int(statusUnsupported),
		Code:    "unsupported",
		Message: "Packet mode is not part of the pure-Go build.",
		Hint:    "Build with CGO_ENABLED=1 on Linux or macOS to use the native library.",
	}
}

// AttachPacket reports that packet mode needs the native library.
func (n *Node) AttachPacket(write PacketWriter) (*PacketInterface, error) {
	if err := n.checkOpen(); err != nil {
		return nil, err
	}
	if write == nil {
		return nil, invalidArgument("The packet writer must not be nil.", "Pass the function that writes a packet to the interface.")
	}
	if _, failure := nodeOf(n.handle); failure != nil {
		return nil, failure
	}
	return nil, noPackets()
}

// Input reports that packet mode needs the native library.
func (p *PacketInterface) Input([]byte) error { return noPackets() }

// Detach does nothing: there is never anything attached.
func (p *PacketInterface) Detach() error { return nil }

// PacketConfig reports that packet mode needs the native library.
func (n *Node) PacketConfig() (string, error) {
	if err := n.checkOpen(); err != nil {
		return "", err
	}
	if _, failure := nodeOf(n.handle); failure != nil {
		return "", failure
	}
	return "", noPackets()
}
