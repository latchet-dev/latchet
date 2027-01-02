package control

import (
	"time"

	"latchet.dev/latchet/internal/wire"
)

const partTimeout = 30 * time.Second

type outcome uint8

const (
	ignored outcome = iota
	applied
	rejected
	// resync asks for a whole map because of this event; waiting means one was
	// asked for already.
	resync
	waiting
)

// view turns whole maps, deltas and parts into one map. It belongs to one
// connection.
type view struct {
	self     wire.NodeID
	current  *wire.Netmap
	pending  bool
	parts    []byte
	version  uint64
	count    int
	next     int
	deadline time.Time
}

func (v *view) resync() outcome {
	v.parts, v.count = nil, 0
	v.pending = true
	return resync
}

func (v *view) applied() uint64 {
	if v.current == nil {
		return 0
	}
	return v.current.Version
}

func (v *view) full(m *wire.Netmap) outcome {
	if m.Self != v.self {
		return rejected
	}
	if m.Version <= v.applied() && !v.pending {
		return ignored
	}
	v.current, v.pending, v.parts, v.count = m, false, nil, 0
	return applied
}

func (v *view) delta(d *wire.Delta) outcome {
	if v.pending {
		return waiting
	}
	if v.current == nil || d.Base != v.current.Version {
		return v.resync()
	}
	next, err := v.current.Apply(d)
	if err != nil {
		return rejected
	}
	v.current = next
	return applied
}

// interrupted ends a running sequence of parts: they arrive back to back, so
// anything in between means the rest cannot be trusted.
func (v *view) interrupted() outcome {
	if v.count == 0 {
		return ignored
	}
	return v.resync()
}

func (v *view) expire(now time.Time) outcome {
	if v.count == 0 || now.Before(v.deadline) {
		return ignored
	}
	return v.resync()
}

func (v *view) part(p *wire.Part, now time.Time) outcome {
	switch {
	// The answer to a request for a whole map can itself come in parts. Only a
	// sequence from its start is that answer, and delta still refuses a change.
	case v.pending && v.count == 0 && p.Index != 0:
		return waiting
	case !v.pending && p.Version <= v.applied():
		return ignored
	case v.count == 0:
		if p.Index != 0 {
			return v.resync()
		}
		v.version, v.count, v.next = p.Version, p.Count, 0
		v.deadline = now.Add(partTimeout)
	case v.version != p.Version || v.count != p.Count || v.next != p.Index:
		return v.resync()
	}
	if len(v.parts)+len(p.Data) > wire.MaxNetmapReassembly {
		return v.resync()
	}
	v.parts = append(v.parts, p.Data...)
	v.next++
	if v.next < v.count {
		return ignored
	}
	data := v.parts
	v.parts, v.count = nil, 0
	message, err := wire.DecodeMessage(data)
	if err != nil || message.Invalid {
		return v.resync()
	}
	switch event := message.Event.(type) {
	case *wire.Netmap:
		return v.full(event)
	case *wire.Delta:
		return v.delta(event)
	}
	return v.resync()
}
