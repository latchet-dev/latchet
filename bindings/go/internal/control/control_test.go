package control

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"latchet.dev/latchet/internal/statedir"
	"latchet.dev/latchet/internal/wire"
)

func answer(status string, body string, headers ...string) string {
	return "HTTP/1.1 " + status + "\r\n" + strings.Join(append(headers, "", ""), "\r\n") + body
}

func TestParseResponse(t *testing.T) {
	body, err := parseResponse([]byte(answer("200 OK", "{}", "Content-Length: 2")), false)
	if err != nil || string(body) != "{}" {
		t.Fatalf("%q, %v", body, err)
	}
	if body, err = parseResponse([]byte(answer("200", "{}", "A: b")), true); err != nil || string(body) != "{}" {
		t.Fatalf("a body that ends with the connection: %q, %v", body, err)
	}
	var status statusError
	if _, err := parseResponse([]byte(answer("302 Found", "", "Location: https://elsewhere.test/")), true); !errors.As(err, &status) || status != 302 {
		t.Errorf("a redirect: %v", err)
	}
	for name, c := range map[string]struct {
		data     string
		complete bool
		want     error
	}{
		"headers not finished":     {"HTTP/1.1 200 OK\r\nA: b\r\n", false, errIncomplete},
		"headers cut":              {"HTTP/1.1 200 OK\r\nA: b\r\n", true, errMalformed},
		"headers without end":      {"HTTP/1.1 200 OK\r\nA: " + strings.Repeat("b", maxResponseHeader), false, errTooLarge},
		"too many headers":         {answer("200 OK", "", strings.Split(strings.Repeat("A: b,", maxResponseLines)+"A: b", ",")...), true, errTooLarge},
		"body not finished":        {answer("200 OK", "{", "Content-Length: 2"), false, errIncomplete},
		"body cut":                 {answer("200 OK", "{", "Content-Length: 2"), true, errMalformed},
		"body too long":            {answer("200 OK", "{}}", "Content-Length: 2"), true, errMalformed},
		"announced too large":      {answer("200 OK", "", "Content-Length: 65537"), false, errTooLarge},
		"sent too large":           {answer("200 OK", strings.Repeat("x", maxResponseBody+1)), false, errTooLarge},
		"two lengths":              {answer("200 OK", "{}", "Content-Length: 2", "content-length: 2"), true, errMalformed},
		"signed length":            {answer("200 OK", "{}", "Content-Length: +2"), true, errMalformed},
		"chunks":                   {answer("200 OK", "0\r\n\r\n", "Transfer-Encoding: chunked"), true, errMalformed},
		"another protocol version": {"HTTP/2 200\r\n\r\n", true, errMalformed},
		"folded header":            {answer("200 OK", "", "A: b", " c"), true, errMalformed},
		"control character":        {answer("200 OK", "", "A: \x00"), true, errMalformed},
	} {
		if _, err := parseResponse([]byte(c.data), c.complete); !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", name, err, c.want)
		}
	}
}

func FuzzResponse(f *testing.F) {
	f.Add([]byte(answer("200 OK", "{}", "Content-Length: 2")), true)
	f.Add([]byte(answer("404 Not Found", "")), false)
	f.Add([]byte("HTTP/1.1 200 OK\r\n"), false)
	f.Fuzz(func(t *testing.T, data []byte, complete bool) {
		body, err := parseResponse(data, complete)
		if err == nil && len(body) > maxResponseBody {
			t.Fatal("a body over the limit was accepted")
		}
		if complete && errors.Is(err, errIncomplete) {
			t.Fatal("a finished answer asks for more")
		}
	})
}

func key(seed byte) (ed25519.PrivateKey, wire.NodeID) {
	raw := make([]byte, ed25519.SeedSize)
	raw[0] = seed
	private := ed25519.NewKeyFromSeed(raw)
	return private, wire.NodeID(private.Public().(ed25519.PublicKey))
}

func ticket(signer ed25519.PrivateKey) wire.Ticket {
	t := wire.Ticket{Payload: []byte("ticket")}
	t.Signature = ed25519.Sign(signer, t.SigningInput())
	return t
}

func TestTrustFollowsAnAnnouncedKey(t *testing.T) {
	const at = 10_000_000
	first, firstID := key(1)
	second, secondID := key(2)
	stranger, _ := key(3)
	trust := NewTrust(firstID, &statedir.NextKey{Key: secondID, At: at})
	for _, c := range []struct {
		now         uint64
		first, next bool
	}{
		{at - nextKeyWindow - 1, true, false},
		{at - nextKeyWindow, true, true},
		{at + oldKeyGrace - 1, true, true},
		{at + oldKeyGrace, false, true},
	} {
		if got := trust.VerifiesTicket(ticket(first), c.now); got != c.first {
			t.Errorf("at %d the old key counts: %v", c.now, got)
		}
		if got := trust.VerifiesTicket(ticket(second), c.now); got != c.next {
			t.Errorf("at %d the new key counts: %v", c.now, got)
		}
		if trust.VerifiesTicket(ticket(stranger), c.now) {
			t.Errorf("at %d a stranger's ticket counts", c.now)
		}
	}
	if !trust.Pin(secondID) || trust.Pin(secondID) || trust.Pinned() != secondID {
		t.Fatal("the switch was not recorded once")
	}
	if !trust.VerifiesTicket(ticket(first), at+1) || trust.VerifiesTicket(ticket(first), at+oldKeyGrace) {
		t.Error("tickets of the old key do not end with the grace period")
	}
	if got := trust.Accepted(at + 1); len(got) != 1 || got[0] != secondID {
		t.Errorf("a server may still present the old key: %v", got)
	}
}

func TestAnnouncementNeedsThePinnedKey(t *testing.T) {
	_, pinned := key(1)
	_, other := key(2)
	trust := NewTrust(pinned, nil)
	// The announcement carries no valid signature of the pinned key.
	if trust.Announce(&wire.ServerKeyNext{Key: other, At: 1}) != nil || trust.Announce(nil) != nil {
		t.Fatal("an unsigned announcement was taken")
	}
	if got := trust.Accepted(Now()); len(got) != 1 || got[0] != pinned {
		t.Fatal("the accepted keys changed")
	}
}

func TestViewKeepsMapsInOrder(t *testing.T) {
	_, self := key(1)
	_, other := key(2)
	netmap := func(version uint64) *wire.Netmap { return &wire.Netmap{Version: version, Self: self} }
	now := time.Now()
	v := view{self: self}
	step := func(name string, got, want outcome) {
		t.Helper()
		if got != want {
			t.Fatalf("%s: outcome %d, want %d", name, got, want)
		}
	}
	step("a change before any map", v.delta(&wire.Delta{Base: 1, Version: 2}), resync)
	step("a change while a map is on its way", v.delta(&wire.Delta{Base: 1, Version: 2}), waiting)
	step("another node's map", v.full(&wire.Netmap{Version: 9, Self: other}), rejected)
	step("the first map", v.full(netmap(5)), applied)
	step("a replay", v.full(netmap(5)), ignored)
	step("an older map", v.full(netmap(4)), ignored)
	if v.applied() != 5 {
		t.Fatalf("version %d", v.applied())
	}
	step("a change to another map", v.delta(&wire.Delta{Base: 4, Version: 6}), resync)
	// The server may have been restored from a backup, so the answer to a
	// request for a whole map counts even when it is older.
	step("the requested map", v.full(netmap(3)), applied)

	part := func(version uint64, index, count int) *wire.Part {
		return &wire.Part{Version: version, Index: index, Count: count, Data: []byte("x")}
	}
	ready := func() { v.full(netmap(3)); v.pending, v.count = false, 0 }
	step("the second part first", v.part(part(9, 1, 3), now), resync)
	ready()
	step("the first part", v.part(part(9, 0, 3), now), ignored)
	step("a part of another map", v.part(part(10, 1, 3), now), resync)
	ready()
	step("the first part", v.part(part(9, 0, 3), now), ignored)
	step("a part twice", v.part(part(9, 0, 3), now), resync)
	ready()
	step("the first part", v.part(part(9, 0, 2), now), ignored)
	step("something in between", v.interrupted(), resync)
	ready()
	step("the first part", v.part(part(9, 0, 2), now), ignored)
	step("still in time", v.expire(now.Add(partTimeout-time.Second)), ignored)
	step("too late", v.expire(now.Add(partTimeout)), resync)
	ready()
	step("the first part", v.part(part(9, 0, 2), now), ignored)
	step("parts that make no map", v.part(part(9, 1, 2), now), resync)
	ready()
	big := &wire.Part{Version: 9, Count: 1 << 20, Data: make([]byte, 32<<10)}
	for ; ; big.Index++ {
		if got := v.part(big, now); got == resync {
			break
		} else if got != ignored || len(v.parts) > wire.MaxNetmapReassembly {
			t.Fatalf("part %d: outcome %d with %d bytes held", big.Index, got, len(v.parts))
		}
	}
	if v.parts != nil {
		t.Error("the refused parts are still held")
	}
}

func TestRetryDelayIsBounded(t *testing.T) {
	for attempt := range 80 {
		if d := retryDelay(attempt); d < 0 || d > maxRetryDelay+firstRetrySpread {
			t.Fatal(fmt.Sprint("attempt ", attempt, " waits ", d))
		}
	}
}
