package session

import (
	"slices"
	"time"

	"latchet.dev/latchet/internal/wire"
)

// Bounds of what a peer can make this node hold for datagrams that never
// become complete.
const (
	maxFragments     = 64
	maxPartial       = 8
	maxPartialMemory = 256 << 10
	partialLifetime  = time.Second
	partialOverhead  = maxFragments*4 + 4*80
)

type outcome uint8

const (
	pending outcome = iota
	complete
	invalid
	limited
)

type span struct{ from, to int }

type partial struct {
	packet   uint64
	deadline time.Time
	payload  []byte
	spans    []span
	received int
}

func (p *partial) cost() int { return len(p.payload) + partialOverhead }

// assembly holds the incomplete packets of one flow.
type assembly struct {
	parts  []*partial
	newest uint64
	// finished has a bit for each of the 128 packets up to newest, so a packet
	// that ended is neither started again nor delivered twice.
	finished [2]uint64
}

func (a *assembly) ended(packet uint64) bool {
	if packet > a.newest {
		return false
	}
	age := a.newest - packet
	return age >= 128 || a.finished[age/64]&(1<<(age%64)) != 0
}

func (a *assembly) finish(packet uint64) {
	if packet > a.newest {
		switch shift := packet - a.newest; {
		case shift >= 128:
			a.finished = [2]uint64{}
		case shift >= 64:
			a.finished = [2]uint64{0, a.finished[0] << (shift - 64)}
		default:
			a.finished[1] = a.finished[1]<<shift | a.finished[0]>>(64-shift)
			a.finished[0] <<= shift
		}
		a.newest = packet
	}
	if age := a.newest - packet; age < 128 {
		a.finished[age/64] |= 1 << (age % 64)
	}
}

// reassembler puts fragmented datagrams of one connection back together.
type reassembler struct{ memory int }

func (r *reassembler) push(a *assembly, d *wire.UDPDatagram, now time.Time) ([]byte, outcome) {
	f := d.Fragment
	if f == nil {
		return d.Payload, complete
	}
	from, to := int(f.Offset), int(f.Offset)+len(d.Payload)
	at := slices.IndexFunc(a.parts, func(p *partial) bool { return p.packet == f.Packet })
	if at < 0 {
		if a.ended(f.Packet) {
			return nil, invalid
		}
		p := &partial{packet: f.Packet, deadline: now.Add(partialLifetime)}
		if len(a.parts) >= maxPartial || r.memory+int(f.Total)+partialOverhead > maxPartialMemory {
			a.finish(f.Packet)
			return nil, limited
		}
		p.payload = make([]byte, f.Total)
		r.memory += p.cost()
		a.parts = append(a.parts, p)
		at = len(a.parts) - 1
	}
	p := a.parts[at]
	overlaps := slices.ContainsFunc(p.spans, func(s span) bool { return from < s.to && s.from < to })
	if int(f.Total) != len(p.payload) || to > len(p.payload) || overlaps {
		r.remove(a, at)
		return nil, invalid
	}
	if len(p.spans) == maxFragments {
		r.remove(a, at)
		return nil, limited
	}
	copy(p.payload[from:], d.Payload)
	p.spans = append(p.spans, span{from, to})
	if p.received += len(d.Payload); p.received == len(p.payload) {
		r.remove(a, at)
		return p.payload, complete
	}
	return nil, pending
}

func (r *reassembler) remove(a *assembly, at int) {
	p := a.parts[at]
	r.memory -= p.cost()
	a.parts = slices.Delete(a.parts, at, at+1)
	a.finish(p.packet)
}

// expire drops packets that took too long and returns how many.
func (r *reassembler) expire(a *assembly, now time.Time) int {
	expired := 0
	for at := 0; at < len(a.parts); {
		if now.Before(a.parts[at].deadline) {
			at++
			continue
		}
		r.remove(a, at)
		expired++
	}
	return expired
}

func (r *reassembler) discard(a *assembly) int {
	count := len(a.parts)
	for _, p := range a.parts {
		r.memory -= p.cost()
	}
	a.parts = nil
	return count
}
