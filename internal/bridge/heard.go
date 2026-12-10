package bridge

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"slices"
	"sync"
	"time"

	"github.com/sierragridteam/sierra-meshrelay/meshproto"
)

// Listening: what the bridge passes along while no client is attached, when
// the host allows it and the relay asked for it (hello.listen and
// welcome.listen).
//
// Heard packets are reduced to records here, on the host's machine
// (meshproto.ParseHeard): no payload byte reaches the relay. Records are kept
// per stretch of listening, a stretch being one unbroken link to one node, so
// the relay can tell "heard nothing" from "wasn't listening". They wait in
// memory until the relay acknowledges them, up to maxHeardBuffered.

const (
	maxHeardBuffered = 4096 // records waiting for the relay
	maxHeardStretch  = 64   // stretches waiting; the oldest goes first
)

// stretch is one unbroken stretch of listening to one node. Times are Unix
// milliseconds by the buffer's clock.
type stretch struct {
	node     string // the node's pubkey
	from, to int64  // to is set once it has ended
	ended    bool
	packets  []meshproto.HeardPacket
	lost     int
}

type heardBuffer struct {
	mu sync.Mutex
	// clock gives the time every record and stretch is stamped with, under
	// mu, so they are in order. The bridge's never steps (Bridge.steady).
	clock     func() time.Time
	boot      string // names this run of the bridge; seq counts from 1 in it
	seq       uint64
	on        bool   // the relay asked for records (sticky across reconnects)
	node      string // the node whose link is up; "" if none
	stretches []*stretch
	buffered  int
	// pending is the message sent and not yet acknowledged. It is sent again
	// as it was, so the relay can tell a repeat by its seq.
	pending *meshproto.HeardMsg
	sent    int64 // records the relay acknowledged
}

func newBoot() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

func (h *heardBuffer) nowLocked() int64 {
	if h.clock == nil {
		return time.Now().UnixMilli()
	}
	return h.clock().UnixMilli()
}

// open returns the stretch still running, or nil.
func (h *heardBuffer) open() *stretch {
	if n := len(h.stretches); n > 0 && !h.stretches[n-1].ended {
		return h.stretches[n-1]
	}
	return nil
}

func (h *heardBuffer) beginLocked() {
	if !h.on || h.node == "" || h.open() != nil {
		return
	}
	if len(h.stretches) >= maxHeardStretch {
		h.buffered -= len(h.stretches[0].packets)
		h.stretches = h.stretches[1:]
		h.pending = nil // it was of the stretch just dropped
	}
	h.stretches = append(h.stretches, &stretch{node: h.node, from: h.nowLocked()})
}

// setOn turns collecting on or off. Off forgets what was waiting.
func (h *heardBuffer) setOn(on bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.on == on {
		return
	}
	h.on = on
	h.stretches, h.buffered, h.pending = nil, 0, nil
	h.beginLocked()
}

// start begins a stretch: the link to node (its pubkey) came up.
func (h *heardBuffer) start(node string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.node = node
	h.beginLocked()
}

// stop ends the running stretch: the node link went down.
func (h *heardBuffer) stop() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.node = ""
	if s := h.open(); s != nil {
		s.to, s.ended = h.nowLocked(), true
	}
}

// add keeps a record, stamped now.
func (h *heardBuffer) add(p meshproto.HeardPacket) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s := h.open()
	if s == nil {
		return
	}
	if h.buffered >= maxHeardBuffered {
		s.lost++
		return
	}
	p.At = h.nowLocked()
	s.packets = append(s.packets, p)
	h.buffered++
}

// next returns the message to send, or false when nothing is due: the one
// still unacknowledged, or else the oldest stretch's next. A running stretch
// with no records is reported once it's quiet long (a heartbeat); an ended
// one always, so its end is known.
func (h *heardBuffer) next(quiet time.Duration) (meshproto.HeardMsg, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.nowLocked()
	if h.pending != nil {
		h.pending.Now = now
		return *h.pending, true
	}
	if len(h.stretches) == 0 {
		return meshproto.HeardMsg{}, false
	}
	s := h.stretches[0]
	n := min(len(s.packets), meshproto.MaxHeardPackets)
	m := meshproto.HeardMsg{Type: meshproto.TypeHeard, Boot: h.boot, Node: s.node,
		From: s.from, Now: now, Lost: s.lost, Packets: slices.Clone(s.packets[:n])}
	switch {
	case n < len(s.packets):
		// More to come from this stretch: this message ends at its last record.
		m.To = m.Packets[n-1].At
	case s.ended:
		m.To = s.to
	default:
		if n == 0 && s.lost == 0 && time.Duration(now-s.from)*time.Millisecond < quiet {
			return meshproto.HeardMsg{}, false
		}
		m.To = now
	}
	h.seq++
	m.Seq = h.seq
	h.pending = &m
	return m, true
}

// took drops what the pending message carried: the relay acknowledged seq.
func (h *heardBuffer) took(seq uint64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	m := h.pending
	if m == nil || m.Seq != seq {
		return
	}
	h.pending = nil
	if len(h.stretches) == 0 {
		return
	}
	s := h.stretches[0]
	n := len(m.Packets)
	s.packets = s.packets[n:]
	h.buffered -= n
	h.sent += int64(n)
	s.lost -= m.Lost
	s.from = m.To
	if s.ended && len(s.packets) == 0 && s.to <= m.To {
		h.stretches = h.stretches[1:]
	}
}

func (h *heardBuffer) counts() (on bool, buffered int, sent int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.on, h.buffered, h.sent
}

// steady is the bridge's clock for heard records: the wall clock at start
// plus the time run since, so a clock that is set while the bridge runs
// never puts a record outside its stretch. The relay corrects for a wrong
// clock (HeardMsg.Now).
func (b *Bridge) steady() time.Time { return b.started.Add(time.Since(b.started)) }

// offers is hello.listen: what this bridge will do if the relay asks.
func (b *Bridge) offers() []string {
	l := []string{meshproto.ListenPushes}
	if b.opts.Config.Host.ShareHeard {
		l = append(l, meshproto.ListenHeard)
	}
	return l
}

// agreed applies welcome.listen to a new session.
func (b *Bridge) agreed(s *session, want []string) {
	offers := b.offers()
	both := func(what string) bool { return slices.Contains(offers, what) && slices.Contains(want, what) }
	s.pushes = both(meshproto.ListenPushes)
	s.heard = both(meshproto.ListenHeard)
	b.heard.setOn(s.heard)
}

// errHeardAck ends a session whose relay stopped acknowledging heard
// messages; what it didn't acknowledge is sent again on the next.
var errHeardAck = errors.New("relay didn't acknowledge a heard message")

// heardLoop sends heard messages while the session lives, one at a time:
// a message is dropped from the buffer only when the relay acknowledges it.
func (b *Bridge) heardLoop(ctx context.Context, s *session) error {
	t := time.NewTicker(b.opts.HeardInterval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
		case <-ctx.Done():
			return nil
		}
		for {
			m, ok := b.heard.next(b.opts.HeardQuiet)
			if !ok {
				break
			}
			if err := s.writeJSON(m); err != nil {
				return err
			}
			timeout := time.NewTimer(b.opts.HeardAckTimeout)
			for acked := false; !acked; {
				select {
				case seq := <-s.heardAcks:
					acked = seq == m.Seq
				case <-timeout.C:
					return errHeardAck
				case <-ctx.Done():
					timeout.Stop()
					return nil
				}
			}
			timeout.Stop()
			b.heard.took(m.Seq)
		}
	}
}
