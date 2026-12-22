package identity

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"math/big"
	"net"
	"testing"
)

func node(t testing.TB, seed byte) *Identity {
	t.Helper()
	raw := make([]byte, ed25519.SeedSize)
	raw[0] = seed
	id, err := New(ed25519.NewKeyFromSeed(raw))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func handshake(client, server *tls.Config) (error, error) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	done := make(chan error, 1)
	go func() {
		err := tls.Server(b, server).Handshake()
		if err != nil {
			b.Close()
		}
		done <- err
	}()
	conn := tls.Client(a, client)
	clientErr := conn.Handshake()
	if clientErr == nil {
		// The verdict of the server on the client's certificate arrives after
		// the client is done.
		go conn.Read(make([]byte, 1))
	} else {
		a.Close()
	}
	return clientErr, <-done
}

func TestOnlyTheExpectedKeyConnects(t *testing.T) {
	alice, bob, mallory := node(t, 1), node(t, 2), node(t, 3)
	server := bob.Server("test/1", Only(alice.ID))
	if c, s := handshake(alice.Client("test/1", "node", Only(bob.ID)), server); c != nil || s != nil {
		t.Fatalf("%v, %v", c, s)
	}
	if c, _ := handshake(alice.Client("test/1", "node", Only(mallory.ID)), server); !errors.Is(c, ErrUntrusted) {
		t.Errorf("a server with another key: %v", c)
	}
	if _, s := handshake(mallory.Client("test/1", "node", Only(bob.ID)), server); !errors.Is(s, ErrUntrusted) {
		t.Errorf("a client with another key: %v", s)
	}
	if _, s := handshake(Anonymous("test/1", "node", Only(bob.ID)), server); s == nil {
		t.Error("a client without a certificate connected")
	}
	// Showing someone else's certificate does not help without the key.
	stolen := mallory.Client("test/1", "node", Only(bob.ID))
	stolen.Certificates = []tls.Certificate{{Certificate: alice.certificate.Certificate, PrivateKey: mallory.key}}
	if _, s := handshake(stolen, server); s == nil {
		t.Error("a stolen certificate connected")
	}
	// The certificate is self-signed, so nothing may come after it.
	chain := [][]byte{alice.certificate.Certificate[0], mallory.certificate.Certificate[0]}
	longer := alice.Client("test/1", "node", Only(bob.ID))
	longer.Certificates = []tls.Certificate{{Certificate: chain, PrivateKey: alice.key}}
	if _, s := handshake(longer, server); s == nil {
		t.Error("a client with two certificates connected")
	}
	if _, s := handshake(alice.Client("other/1", "node", Only(bob.ID)), server); s == nil {
		t.Error("another protocol connected")
	}
	old := alice.Client("test/1", "node", Only(bob.ID))
	old.MinVersion, old.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	if _, s := handshake(old, server); s == nil {
		t.Error("TLS 1.2 connected")
	}
}

func TestPeerKey(t *testing.T) {
	alice := node(t, 1)
	der := alice.certificate.Certificate[0]
	if key, err := PeerKey(der); err != nil || key != alice.ID {
		t.Fatal(key, err)
	}
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1)}
	other, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	for name, raw := range map[string][]byte{
		"another key type": other, "empty": nil, "cut": der[:len(der)-1], "too long": append(der[:len(der):len(der)], make([]byte, maxCertificate)...),
	} {
		if _, err := PeerKey(raw); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func FuzzPeerKey(f *testing.F) {
	f.Add(node(f, 1).certificate.Certificate[0])
	f.Fuzz(func(t *testing.T, raw []byte) { _, _ = PeerKey(raw) })
}
