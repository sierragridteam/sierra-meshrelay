package bridge

import (
	"context"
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
// per stretch of listening, a stretch being one unbroken node link, so the
// relay can tell "heard nothing" from "wasn't listening". They wait in memory
// while the relay is away, up to maxHeardBuffered.

const (
	maxHeardBuffered = 4096 // records waiting for the relay
	maxHeardStretch  = 64   // stretches waiting; the oldest goes first
)

// stretch is one unbroken stretch of listening.
type stretch struct {
	from, to time.Time // to is set once it has ended
	packets  []meshproto.HeardPacket
	lost     int
}

type heardBuffer struct {
	mu        sync.Mutex
	on        bool // the relay asked for records (sticky across reconnects)
	up        bool // the node link is up
	stretches []*stretch
	buffered  int
	sent      int64 // records the relay took
}

// open returns the stretch still running, or nil.
func (h *heardBuffer) open() *stretch {
	if n := len(h.stretches); n > 0 && h.stretches[n-1].to.IsZero() {
		return h.stretches[n-1]
	}
	return nil
}

// setOn turns collecting on or off. Off forgets what was waiting.
func (h *heardBuffer) setOn(on bool, now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.on == on {
		return
	}
	h.on = on
	h.stretches, h.buffered = nil, 0
	if on && h.up {
		h.stretches = []*stretch{{from: now}}
	}
}

// start begins a stretch: the node link came up.
func (h *heardBuffer) start(now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.up = true
	if !h.on || h.open() != nil {
		return
	}
	if len(h.stretches) >= maxHeardStretch {
		h.buffered -= len(h.stretches[0].packets)
		h.stretches = h.stretches[1:]
	}
	h.stretches = append(h.stretches, &stretch{from: now})
}

// stop ends the running stretch: the node link went down.
func (h *heardBuffer) stop(now time.Time) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.up = false
	if s := h.open(); s != nil {
		s.to = now
	}
}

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
	s.packets = append(s.packets, p)
	h.buffered++
}

// next builds the next message to send, or reports false when nothing is
// due. A running stretch with no records is reported once it's quiet long
// (a heartbeat); an ended one is always reported, so its end is known.
func (h *heardBuffer) next(now time.Time, quiet time.Duration) (meshproto.HeardMsg, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.stretches) == 0 {
		return meshproto.HeardMsg{}, false
	}
	s := h.stretches[0]
	m := meshproto.HeardMsg{Type: meshproto.TypeHeard, From: s.from.UnixMilli(), Now: now.UnixMilli()}
	n := min(len(s.packets), meshproto.MaxHeardPackets)
	m.Packets = slices.Clone(s.packets[:n])
	switch {
	case n < len(s.packets):
		// More to come from this stretch: this message ends at its last record.
		m.To = max(m.Packets[n-1].At, m.From)
	case !s.to.IsZero():
		m.To, m.Lost = s.to.UnixMilli(), s.lost
	default:
		if n == 0 && s.lost == 0 && now.Sub(s.from) < quiet {
			return meshproto.HeardMsg{}, false
		}
		m.To, m.Lost = max(now.UnixMilli(), m.From), s.lost
	}
	return m, true
}

// took drops what message m carried, once the relay has it.
func (h *heardBuffer) took(m meshproto.HeardMsg) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.stretches) == 0 || h.stretches[0].from.UnixMilli() != m.From {
		return // forgotten meanwhile (setOn, or dropped as the oldest)
	}
	s := h.stretches[0]
	n := min(len(m.Packets), len(s.packets))
	s.packets = s.packets[n:]
	h.buffered -= n
	h.sent += int64(n)
	s.lost -= min(m.Lost, s.lost)
	s.from = time.UnixMilli(m.To)
	if !s.to.IsZero() && len(s.packets) == 0 && s.to.UnixMilli() <= m.To {
		h.stretches = h.stretches[1:]
	}
}

func (h *heardBuffer) counts() (on bool, buffered int, sent int64) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.on, h.buffered, h.sent
}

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
	b.heard.setOn(s.heard, time.Now())
}

// heardLoop sends heard messages while the session lives.
func (b *Bridge) heardLoop(ctx context.Context, s *session) error {
	t := time.NewTicker(b.opts.HeardInterval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			for {
				m, ok := b.heard.next(time.Now(), b.opts.HeardQuiet)
				if !ok {
					break
				}
				if err := s.writeJSON(m); err != nil {
					return err
				}
				b.heard.took(m)
			}
		case <-ctx.Done():
			return nil
		}
	}
}
