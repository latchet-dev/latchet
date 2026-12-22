// Package identity turns the node key into TLS configurations. A node is its
// Ed25519 key: certificates only carry that key, and a peer is accepted by
// comparing keys, never by a certificate authority or a name.
package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"time"

	"latchet.dev/latchet/internal/wire"
)

const maxCertificate = 2048

var (
	errCertificate = errors.New("the certificate does not carry an Ed25519 key")
	// ErrUntrusted reports a peer that presented another key than expected.
	ErrUntrusted = errors.New("the peer presented a key this node does not trust")
)

// Identity is a node key with the certificate that carries it.
type Identity struct {
	ID          wire.NodeID
	key         ed25519.PrivateKey
	certificate tls.Certificate
}

// New builds the certificate for a node key.
func New(key ed25519.PrivateKey) (*Identity, error) {
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "node"},
		NotBefore:    time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(9999, 12, 31, 23, 59, 59, 0, time.UTC),
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, err
	}
	return &Identity{
		ID:          wire.NodeID(key.Public().(ed25519.PublicKey)),
		key:         key,
		certificate: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key},
	}, nil
}

// Sign signs a message with the node key.
func (i *Identity) Sign(message []byte) []byte { return ed25519.Sign(i.key, message) }

// PeerKey returns the key a certificate carries.
func PeerKey(raw []byte) (wire.NodeID, error) {
	if len(raw) > maxCertificate {
		return wire.NodeID{}, errCertificate
	}
	certificate, err := x509.ParseCertificate(raw)
	if err != nil {
		return wire.NodeID{}, errCertificate
	}
	key, ok := certificate.PublicKey.(ed25519.PublicKey)
	if !ok || len(key) != ed25519.PublicKeySize {
		return wire.NodeID{}, errCertificate
	}
	return wire.NodeID(key), nil
}

// ConnectedPeer returns the key the other side of a finished handshake proved
// to own.
func ConnectedPeer(state tls.ConnectionState) (wire.NodeID, error) {
	if len(state.PeerCertificates) == 0 {
		return wire.NodeID{}, errCertificate
	}
	return PeerKey(state.PeerCertificates[0].Raw)
}

func base(alpn string, accept func(wire.NodeID) error) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
		NextProtos:       []string{alpn},
		// Every connection runs a full handshake, so the key check below runs
		// every time.
		SessionTicketsDisabled: true,
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			// A peer has one self-signed certificate and nothing to chain it to.
			if len(raw) != 1 {
				return errCertificate
			}
			key, err := PeerKey(raw[0])
			if err != nil {
				return err
			}
			return accept(key)
		},
	}
}

// Client returns the configuration for connecting to a peer whose key accept
// approves. The check replaces certificate validation, which has nothing to
// say about a self-signed certificate.
func (i *Identity) Client(alpn, serverName string, accept func(wire.NodeID) error) *tls.Config {
	config := base(alpn, accept)
	config.InsecureSkipVerify = true
	config.ServerName = serverName
	config.Certificates = []tls.Certificate{i.certificate}
	return config
}

// Anonymous is Client for a server that identifies its clients another way.
func Anonymous(alpn, serverName string, accept func(wire.NodeID) error) *tls.Config {
	config := base(alpn, accept)
	config.InsecureSkipVerify = true
	config.ServerName = serverName
	return config
}

// Server returns the configuration for accepting peers whose key accept
// approves.
func (i *Identity) Server(alpn string, accept func(wire.NodeID) error) *tls.Config {
	config := base(alpn, accept)
	config.ClientAuth = tls.RequireAnyClientCert
	config.Certificates = []tls.Certificate{i.certificate}
	return config
}

// Only accepts exactly one key.
func Only(expected wire.NodeID) func(wire.NodeID) error {
	return func(key wire.NodeID) error {
		if key != expected {
			return ErrUntrusted
		}
		return nil
	}
}
