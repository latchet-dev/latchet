package session

import (
	"context"
	"slices"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/qlog"
	"github.com/quic-go/quic-go/qlogwriter"
)

// tracker follows a connection through the engine's event hook. The engine has
// no other way to tell which packets it could authenticate and whether the
// peer acknowledged the end of a stream.
type tracker struct {
	// received counts the packets the engine decrypted.
	received atomic.Uint64
	// closing runs when the peer closed the connection, before the engine
	// acts on it.
	closing atomic.Pointer[func()]

	mu      sync.Mutex
	streams map[int64]*progress
	// sent[head:] is in the order of the packet numbers.
	sent    []sentFrame
	head    int
	largest int64
}

type sentFrame struct {
	packet, stream, from, to int64
	fin                      bool
}

// progress is what the peer has acknowledged of one stream.
type progress struct {
	// base is where the tracking starts: what came before was answered.
	base  int64
	acked []ackedSpan
	final int64
	// done is closed when the peer has everything, or wants nothing more.
	done    chan struct{}
	stopped bool
	// moved counts the signs that the peer receives and reads the stream.
	moved atomic.Int64
	over  func()
}

func (p *progress) finish(stopped bool) {
	p.stopped = stopped
	close(p.done)
}

type ackedSpan struct{ from, to int64 }

// keepSent is how far behind the newest acknowledged packet a frame is still
// remembered. The engine has sent the data again long before that.
const keepSent = 4096

type trackerKey struct{}

func withTracker(ctx context.Context) (context.Context, *tracker) {
	t := &tracker{streams: map[int64]*progress{}}
	return context.WithValue(ctx, trackerKey{}, t), t
}

func trackerOf(ctx context.Context) *tracker {
	t, _ := ctx.Value(trackerKey{}).(*tracker)
	return t
}

func traceConnection(ctx context.Context, _ bool, _ quic.ConnectionID) qlogwriter.Trace {
	if t := trackerOf(ctx); t != nil {
		return t
	}
	return nil
}

// AddProducer implements qlogwriter.Trace.
func (t *tracker) AddProducer() qlogwriter.Recorder { return t }

// SupportsSchemas implements qlogwriter.Trace.
func (t *tracker) SupportsSchemas(string) bool { return false }

// Close implements qlogwriter.Recorder.
func (t *tracker) Close() error { return nil }

// RecordEvent implements qlogwriter.Recorder.
func (t *tracker) RecordEvent(event qlogwriter.Event) {
	switch e := event.(type) {
	case qlog.PacketReceived:
		t.received.Add(1)
		if e.Header.PacketType != qlog.PacketType1RTT {
			return
		}
		for _, f := range e.Frames {
			switch f := f.Frame.(type) {
			case *qlog.AckFrame:
				t.acknowledged(f)
			case *qlog.MaxStreamDataFrame:
				t.reading(int64(f.StreamID))
			case *qlog.StopSendingFrame:
				t.stopped(int64(f.StreamID))
			case *qlog.ConnectionCloseFrame:
				if closing := t.closing.Load(); closing != nil {
					(*closing)()
				}
			}
		}
	case qlog.PacketSent:
		if e.Header.PacketType != qlog.PacketType1RTT {
			return
		}
		for _, f := range e.Frames {
			if s, ok := f.Frame.(*qlog.StreamFrame); ok {
				t.mu.Lock()
				if t.streams[int64(s.StreamID)] != nil {
					t.sent = append(t.sent, sentFrame{
						packet: int64(e.Header.PacketNumber),
						stream: int64(s.StreamID),
						from:   s.Offset,
						to:     s.Offset + s.Length,
						fin:    s.Fin,
					})
				}
				t.mu.Unlock()
			}
		}
	}
}

func (t *tracker) reading(stream int64) {
	t.mu.Lock()
	if p := t.streams[stream]; p != nil {
		p.moved.Add(1)
	}
	t.mu.Unlock()
}

func (t *tracker) stopped(stream int64) {
	t.mu.Lock()
	p := t.streams[stream]
	delete(t.streams, stream)
	t.mu.Unlock()
	if p != nil {
		p.finish(true)
		p.over()
	}
}

func (t *tracker) acknowledged(ack *qlog.AckFrame) {
	var finished []*progress
	t.mu.Lock()
	defer func() {
		t.mu.Unlock()
		for _, p := range finished {
			p.finish(false)
			p.over()
		}
	}()
	for _, r := range ack.AckRanges {
		t.largest = max(t.largest, int64(r.Largest))
		from, to := int64(r.Smallest), int64(r.Largest)
		sent := t.sent[t.head:]
		at := sort.Search(len(sent), func(i int) bool { return sent[i].packet >= from })
		for ; at < len(sent) && sent[at].packet <= to; at++ {
			if f := &sent[at]; f.stream >= 0 {
				if p := t.credit(*f); p != nil {
					finished = append(finished, p)
				}
				f.stream = -1
			}
		}
	}
	for t.head < len(t.sent) && (t.sent[t.head].stream < 0 || t.sent[t.head].packet < t.largest-keepSent) {
		t.head++
	}
	switch rest := t.sent[t.head:]; {
	case len(rest) == 0 && cap(t.sent) > keepSent:
		t.sent, t.head = nil, 0
	case t.head > len(rest):
		// Moving the rest only once it is the smaller part keeps the cost of
		// an acknowledgement constant.
		t.sent, t.head = append(t.sent[:0], rest...), 0
	}
}

// credit counts one acknowledged frame and returns the stream it completed.
func (t *tracker) credit(f sentFrame) *progress {
	p := t.streams[f.stream]
	if p == nil {
		return nil
	}
	p.moved.Add(1)
	if f.fin {
		p.final = f.to
	}
	at := sort.Search(len(p.acked), func(i int) bool { return p.acked[i].to >= f.from })
	merged := ackedSpan{f.from, f.to}
	end := at
	for end < len(p.acked) && p.acked[end].from <= merged.to {
		merged.from = min(merged.from, p.acked[end].from)
		merged.to = max(merged.to, p.acked[end].to)
		end++
	}
	p.acked = slices.Replace(p.acked, at, end, merged)
	if p.final >= 0 && len(p.acked) == 1 && p.acked[0].from <= p.base && p.acked[0].to >= p.final {
		delete(t.streams, f.stream)
		return p
	}
	return nil
}

// follow starts to track what this node sends on a stream from an offset. over
// is called when the peer has all of it.
func (t *tracker) follow(stream quic.StreamID, base int, over func()) *progress {
	p := &progress{base: int64(base), final: -1, done: make(chan struct{}), over: over}
	t.mu.Lock()
	t.streams[int64(stream)] = p
	t.mu.Unlock()
	return p
}

func (t *tracker) forget(stream quic.StreamID) {
	t.mu.Lock()
	delete(t.streams, int64(stream))
	t.mu.Unlock()
}
