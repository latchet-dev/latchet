package wire

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base32"
	"encoding/hex"
	"errors"
	"net/netip"
	"strconv"
	"strings"
)

// Names fixed by the protocol.
const (
	JoinTokenPrefix    = "latchet1."
	ShortKeyPrefix     = "latchet1_"
	DiscoveryPath      = "/.well-known/latchet-join"
	DomainSuffix       = "latchet.internal"
	PeerALPN           = "latchet/1"
	ControlALPN        = "latchet-ctl/1"
	RelayALPN          = "latchet-relay/1"
	ProtocolVersion    = 2
	serverKeyNextLabel = "latchet-server-key-next/1"
)

// NodeID is a node's Ed25519 public key.
type NodeID [32]byte

// ParseNodeID parses 64 lowercase hexadecimal characters.
func ParseNodeID(text string) (NodeID, error) {
	var id NodeID
	return id, parseHex(text, id[:])
}

func parseHex(text string, out []byte) error {
	if len(text) != 2*len(out) || strings.ToLower(text) != text {
		return errValue
	}
	_, err := hex.Decode(out, []byte(text))
	return err
}

// String returns the 64 character text form.
func (id NodeID) String() string { return hex.EncodeToString(id[:]) }

// Short returns the form used in diagnostics.
func (id NodeID) Short() string { return id.String()[:10] }

// Compare orders two keys by their bytes.
func (id NodeID) Compare(other NodeID) int { return bytes.Compare(id[:], other[:]) }

// Verify checks an Ed25519 signature made by this key.
func (id NodeID) Verify(message, signature []byte) bool {
	return ed25519.Verify(id[:], message, signature)
}

// NetworkID names one network.
type NetworkID [16]byte

// ParseNetworkID parses the 22 character text form.
func ParseNetworkID(text string) (NetworkID, error) {
	var id NetworkID
	raw, err := DecodeBase64(text, len(id))
	if err != nil || len(raw) != len(id) {
		return id, errValue
	}
	copy(id[:], raw)
	return id, nil
}

// String returns the 22 character text form.
func (id NetworkID) String() string { return EncodeBase64(id[:]) }

// NodeIP6 derives the overlay address of a node. The server cannot attach an
// address to a key it does not belong to, because every receiver derives it.
func NodeIP6(network NetworkID, node NodeID) netip.Addr {
	prefix := sha256.Sum256(append([]byte("latchet overlay-ip6 network prefix v1"), network[:]...))
	suffix := sha256.Sum256(append([]byte("latchet overlay-ip6 node suffix v1"), node[:]...))
	var ip [16]byte
	ip[0] = 0xfd
	copy(ip[1:6], prefix[:5])
	copy(ip[6:], suffix[:10])
	return netip.AddrFrom16(ip)
}

// ValidLabel reports whether text is a node name, tag or route name.
func ValidLabel(text string) bool {
	if text == "" || len(text) > MaxNodeName || text[0] == '-' || text[len(text)-1] == '-' {
		return false
	}
	return lowerAlnumHyphen(text)
}

func lowerAlnumHyphen(text string) bool {
	for i := 0; i < len(text); i++ {
		c := text[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

func allDigits(text string) bool {
	return strings.Trim(text, "0123456789") == ""
}

// Endpoint is one control plane address.
type Endpoint struct {
	Host string
	Port uint16
}

// ParseEndpoint parses host:port, with an IPv6 literal in brackets.
func ParseEndpoint(text string) (Endpoint, error) {
	var host, port string
	if strings.Contains(text, " ") {
		return Endpoint{}, errValue
	}
	if rest, bracketed := strings.CutPrefix(text, "["); bracketed {
		var tail string
		var found bool
		host, tail, found = strings.Cut(rest, "]")
		if !found || !strings.HasPrefix(tail, ":") {
			return Endpoint{}, errValue
		}
		if _, ok := parseIPv6(host); !ok {
			return Endpoint{}, errValue
		}
		port = tail[1:]
	} else {
		split := strings.LastIndexByte(text, ':')
		if split < 0 || strings.ContainsAny(text, "[]") {
			return Endpoint{}, errValue
		}
		host, port = text[:split], text[split+1:]
		if !validHost(host) {
			return Endpoint{}, errValue
		}
	}
	number, ok := parsePort(port)
	if !ok || number == 0 {
		return Endpoint{}, errValue
	}
	return Endpoint{Host: host, Port: number}, nil
}

func validHost(host string) bool {
	if host == "" || len(host) > MaxHostname {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		if !lowerAlnumHyphen(strings.ToLower(label)) || strings.ContainsFunc(label, func(c rune) bool { return c > 127 }) {
			return false
		}
	}
	return true
}

// String returns the dialable text form.
func (e Endpoint) String() string {
	port := strconv.Itoa(int(e.Port))
	if strings.Contains(e.Host, ":") {
		return "[" + e.Host + "]:" + port
	}
	return e.Host + ":" + port
}

// ValidJoinSecret reports whether text is a canonical join secret.
func ValidJoinSecret(text string) bool {
	if len(text) < MinJoinSecret || len(text) > MaxJoinSecret {
		return false
	}
	_, err := DecodeBase64(text, MaxJoinSecret*3/4)
	return err == nil
}

// JoinToken is a parsed join key. It has no String method on purpose: the
// secret must never reach a log through a format verb.
type JoinToken struct {
	Endpoints []Endpoint
	ServerKey NodeID
	Secret    string
	// Locked is set when the key belongs to a network that uses a network
	// lock.
	Locked bool
}

// GoString keeps the secret out of %#v.
func (t JoinToken) GoString() string { return "JoinToken(<redacted>)" }

// String keeps the secret out of %v.
func (t JoinToken) String() string { return "JoinToken(<redacted>)" }

var errToken = errors.New("the join key is not valid")

// ParseJoinToken parses the long form of a join key.
func ParseJoinToken(text string) (JoinToken, error) {
	text = strings.TrimSpace(text)
	encoded, ok := strings.CutPrefix(text, JoinTokenPrefix)
	if !ok || len(text) > MaxJoinToken || encoded == "" {
		return JoinToken{}, errToken
	}
	payload, err := DecodeBase64(encoded, MaxJoinTokenPayload)
	if err != nil {
		return JoinToken{}, errToken
	}
	object, err := ParseObject(payload)
	if err != nil {
		return JoinToken{}, errToken
	}
	var root fields
	f := root.open(object, "u", "k", "s", "m", "n", "g", "a")
	texts := []string{f.str("u")}
	if !f.null("m") {
		more := f.strings("m", MaxExtraEndpoints)
		if len(more) == 0 {
			f.fail()
		}
		texts = append(texts, more...)
	}
	token := JoinToken{Secret: f.str("s")}
	token.ServerKey, err = ParseNodeID(f.str("k"))
	if f.err != nil || err != nil || !ValidJoinSecret(token.Secret) {
		return JoinToken{}, errToken
	}
	for _, text := range texts {
		endpoint, err := ParseEndpoint(text)
		if err != nil {
			return JoinToken{}, errToken
		}
		token.Endpoints = append(token.Endpoints, endpoint)
	}
	if !f.null("n") || !f.null("g") || !f.null("a") {
		token.Locked = true
		_, keyErr := ParseNodeID(f.str("n"))
		grant, grantErr := DecodeBase64(f.str("g"), MaxLockGrant)
		_, admissionErr := DecodeBase64(f.str("a"), MaxLockAdmissionKey)
		if f.err != nil || keyErr != nil || grantErr != nil || admissionErr != nil || checkLockGrant(grant) != nil {
			return JoinToken{}, errToken
		}
	}
	return token, nil
}

// ShortKey is a parsed short join key.
type ShortKey struct {
	secret      [16]byte
	fingerprint [16]byte
	Domain      string
}

// GoString keeps the secret out of %#v.
func (k ShortKey) GoString() string { return "ShortKey(<redacted>)" }

// String keeps the secret out of %v.
func (k ShortKey) String() string { return "ShortKey(<redacted>)" }

// IsShortKey reports whether text claims to be the short form.
func IsShortKey(text string) bool {
	return strings.HasPrefix(strings.TrimSpace(text), ShortKeyPrefix)
}

const shortFieldLen = 26

// ParseShortKey parses the short form of a join key.
func ParseShortKey(text string) (ShortKey, error) {
	text = strings.TrimSpace(text)
	rest, ok := strings.CutPrefix(text, ShortKeyPrefix)
	domainAt := 2 * (shortFieldLen + 1)
	if !ok || len(text) > MaxShortJoinKey || len(rest) <= domainAt ||
		rest[shortFieldLen] != '.' || rest[domainAt-1] != '.' {
		return ShortKey{}, errToken
	}
	var key ShortKey
	if !decodeBase32(rest[:shortFieldLen], &key.secret) ||
		!decodeBase32(rest[shortFieldLen+1:domainAt-1], &key.fingerprint) ||
		!validDiscoveryDomain(rest[domainAt:]) {
		return ShortKey{}, errToken
	}
	key.Domain = rest[domainAt:]
	return key, nil
}

var lowerBase32 = base32.NewEncoding("abcdefghijklmnopqrstuvwxyz234567").WithPadding(base32.NoPadding)

func decodeBase32(text string, out *[16]byte) bool {
	raw, err := lowerBase32.DecodeString(text)
	if err != nil || len(raw) != len(out) {
		return false
	}
	copy(out[:], raw)
	// The last character carries two bits that must be zero, and the decoder
	// skips line breaks; only the canonical text survives the round trip.
	return lowerBase32.EncodeToString(raw) == text
}

func validDiscoveryDomain(text string) bool {
	if text == "" || len(text) > MaxDiscoveryDomain {
		return false
	}
	labels := strings.Split(text, ".")
	for _, label := range labels {
		if !ValidLabel(label) {
			return false
		}
	}
	return len(labels) >= 2 && !allDigits(labels[len(labels)-1])
}

// Problems of a discovery document, told apart so each keeps its error code.
var (
	ErrDiscoveryInvalid   = errors.New("the discovery document is not valid")
	ErrDiscoveryKey       = errors.New("the discovery document names a different server key")
	ErrDiscoverySignature = errors.New("the discovery document signature is not valid")
)

// Pins reports whether the join key names this server key.
func (k ShortKey) Pins(key NodeID) bool {
	hash := sha256.Sum256(key[:])
	return bytes.Equal(hash[:16], k.fingerprint[:])
}

// Resolve checks a discovery document against the short key and returns the
// full join key. The fingerprint in the short key pins the server key, so the
// web server that delivered the document cannot substitute another network.
func (k ShortKey) Resolve(document []byte) (JoinToken, error) {
	object, err := ParseObject(document)
	if err != nil {
		return JoinToken{}, ErrDiscoveryInvalid
	}
	var root fields
	outer := root.open(object, "payload", "signature")
	payload, payloadErr := DecodeBase64(outer.str("payload"), MaxDiscoveryPayload)
	signature, signatureErr := DecodeBase64(outer.str("signature"), ed25519.SignatureSize)
	if outer.err != nil || payloadErr != nil || signatureErr != nil || len(signature) != ed25519.SignatureSize {
		return JoinToken{}, ErrDiscoveryInvalid
	}
	object, err = ParseObject(payload)
	if err != nil {
		return JoinToken{}, ErrDiscoveryInvalid
	}
	inner := root.open(object, "v", "k", "u")
	version := inner.uint("v", MaxSafeInt)
	key, keyErr := ParseNodeID(inner.str("k"))
	addresses := inner.strings("u", 1+MaxExtraEndpoints)
	if inner.err != nil || keyErr != nil || version != 1 || len(addresses) == 0 {
		return JoinToken{}, ErrDiscoveryInvalid
	}
	token := JoinToken{ServerKey: key, Secret: EncodeBase64(k.secret[:])}
	for _, text := range addresses {
		endpoint, err := ParseEndpoint(text)
		if err != nil {
			return JoinToken{}, ErrDiscoveryInvalid
		}
		token.Endpoints = append(token.Endpoints, endpoint)
	}
	if !k.Pins(key) {
		return JoinToken{}, ErrDiscoveryKey
	}
	if !key.Verify(tagged("join-discovery/1", payload), signature) {
		return JoinToken{}, ErrDiscoverySignature
	}
	return token, nil
}

// tagged builds the input of a signature that is bound to one purpose.
func tagged(tag string, payload []byte) []byte {
	out := make([]byte, 0, len(tag)+1+len(payload))
	out = append(out, tag...)
	out = append(out, 0)
	return append(out, payload...)
}

// checkLockGrant checks the layout of a signed network lock grant. A node of
// this package never enforces the lock, but a map or key that carries a
// malformed proof comes from a broken or hostile sender and is rejected.
func checkLockGrant(data []byte) error {
	r := reader{rest: data}
	const prefix = "latchet-lock-grant-3"
	if string(r.take(len(prefix))) != prefix {
		return errValue
	}
	r.take(16)
	count := int(r.u8())
	if count > MaxTags {
		return errLimit
	}
	previous := ""
	for i := 0; i < count; i++ {
		tag := string(r.take(int(r.u8())))
		if r.err != nil || !ValidLabel(tag) || i > 0 && previous >= tag {
			return errValue
		}
		previous = tag
	}
	if r.u8() > 1 || !r.deadline() || r.u16() == 0 {
		return errValue
	}
	r.take(32)
	if r.u64() == 0 {
		return errValue
	}
	if length := int(r.u8()); length != 0 && !ValidLabel(string(r.take(length))) {
		return errValue
	}
	r.take(ed25519.SignatureSize)
	return r.finish()
}

// checkLockMember checks the layout of a signed member declaration.
func checkLockMember(data []byte) error {
	r := reader{rest: data}
	const prefix = "latchet-lock-member-2"
	if string(r.take(len(prefix))) != prefix {
		return errValue
	}
	r.take(32 + 16)
	if !ValidLabel(string(r.take(int(r.u8())))) {
		return errValue
	}
	r.u64()
	if !r.deadline() {
		return errValue
	}
	r.take(ed25519.SignatureSize)
	return r.finish()
}

// deadline skips an optional time and reports whether its marker was valid.
func (r *reader) deadline() bool {
	switch r.u8() {
	case 0:
		return true
	case 1:
		r.u64()
		return true
	}
	return false
}
