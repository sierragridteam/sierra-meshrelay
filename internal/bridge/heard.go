package bridge

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/sierragridteam/sierra-meshrelay/meshproto"
)

// Listening: what the bridge passes along while no client is attached, when
// the host allows it and the relay asked for it (hello.listen and
// welcome.listen).
//
// Heard packets are reduced to records here, on the host's machine
// (meshproto.HeardChannels.ParseHeard). Of a payload, a record carries only
// what is public: an advert, which a node sends in the clear, and, if the host shares
// messages, the sender name, text and timestamp of a message on a public channel the
// relay named. No other payload byte reaches the relay, and none of this is
// ever logged. Records are kept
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
	// steady gives the time every record and stretch is stamped with, under
	// mu, so they are in order. The bridge's never steps (Bridge.steady).
	// wall is the computer's clock, which may: see jumpLocked.
	steady, wall func() time.Time
	offset       int64 // ms added to steady: what jumps have moved the clock by
	lead         int64 // wall minus steady at the last reading
	leadSet      bool
	last         int64  // the last time given out
	boot         string // names this run of the bridge; seq counts from 1 in it
	seq          uint64
	on           bool // the relay asked for records (sticky across reconnects)
	// channels are the public channels whose messages are read into records,
	// and refused what the relay asked for besides (both sticky too).
	channels meshproto.HeardChannels
	refused  refusedChannels
	node     string // the node whose link is up; "" if none
	// stretches wait for the relay, oldest first.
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

// maxClockJump is how far the computer's clock may gain on the steady one
// between two readings before the bridge takes it that time passed unseen.
// The bridge reads the clock every few seconds (heardClock), and nothing
// but a sleep or a clock being set makes the two part.
const maxClockJump = 5 * time.Second

// nowLocked reads the clock. If the computer's clock has gained on the
// steady one since the last reading, the computer slept (a steady clock
// stops in suspend on most systems) or its clock was set forward. The
// bridge can't say it listened through that time: the running stretch ends
// at the last time known good, the clock moves up by the gain, and a new
// stretch starts. What was stamped before keeps its times, which is right
// after a sleep; after a clock set forward they stay as wrong as the clock
// was. A clock set back changes nothing here, and is the new mark to
// measure the next gain from.
func (h *heardBuffer) nowLocked() int64 {
	if h.steady == nil {
		h.last = max(h.last, time.Now().UnixMilli())
		return h.last
	}
	steady := h.steady().UnixMilli()
	now := steady + h.offset
	if h.wall != nil {
		lead := h.wall().UnixMilli() - steady
		gain := lead - h.lead
		if !h.leadSet {
			gain, h.leadSet = 0, true
		}
		h.lead = lead
		if gain > maxClockJump.Milliseconds() {
			if s := h.open(); s != nil {
				s.to, s.ended = max(h.last, s.from), true
			}
			h.offset += gain
			now += gain
			h.last = now
			h.beginLocked(now)
			return now
		}
	}
	h.last = max(h.last, now)
	return h.last
}

// touch reads the clock, so a jump is noticed close to when it happened.
func (h *heardBuffer) touch() {
	h.mu.Lock()
	h.nowLocked()
	h.mu.Unlock()
}

// open returns the stretch still running, or nil.
func (h *heardBuffer) open() *stretch {
	if n := len(h.stretches); n > 0 && !h.stretches[n-1].ended {
		return h.stretches[n-1]
	}
	return nil
}

// beginLocked starts a stretch at now, if one should be running and none is.
func (h *heardBuffer) beginLocked(now int64) {
	if !h.on || h.node == "" || h.open() != nil {
		return
	}
	if len(h.stretches) >= maxHeardStretch {
		h.buffered -= len(h.stretches[0].packets)
		h.stretches = h.stretches[1:]
		h.pending = nil // it was of the stretch just dropped
	}
	h.stretches = append(h.stretches, &stretch{node: h.node, from: now})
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
	h.beginLocked(h.nowLocked())
}

// maxRefusedShown bounds what is kept of the names a relay sent that aren't
// public channels', for the host to see.
const (
	maxRefusedShown    = meshproto.MaxHeardChannels
	maxRefusedNameSize = 40
)

// refusedChannels is what a relay asked for that the bridge doesn't report.
type refusedChannels struct {
	// notPublic are names that aren't a public channel's, cut to
	// maxRefusedNameSize bytes each; more counts those past maxRefusedShown.
	notPublic []string
	more      int
	// pastLimit counts public channels' names after the first
	// meshproto.MaxHeardChannels.
	pastLimit int
}

func refusedOf(notPublic, pastLimit []string) refusedChannels {
	r := refusedChannels{pastLimit: len(pastLimit), more: max(0, len(notPublic)-maxRefusedShown)}
	for _, name := range notPublic[:len(notPublic)-r.more] {
		r.notPublic = append(r.notPublic, strings.ToValidUTF8(name[:min(len(name), maxRefusedNameSize)], ""))
	}
	return r
}

func (r refusedChannels) count() int { return len(r.notPublic) + r.more + r.pastLimit }

// setChannels sets the public channels whose messages are read, and the
// names the relay sent that were refused. A message already waiting, of a
// channel no longer among them, is taken out of its record: nothing leaves
// for a channel that isn't asked for now. It reports whether the channels
// changed.
func (h *heardBuffer) setChannels(c meshproto.HeardChannels, refused refusedChannels) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	changed := !slices.Equal(h.channels.Names(), c.Names())
	h.channels, h.refused = c, refused
	strip := func(packets []meshproto.HeardPacket) {
		for i, p := range packets {
			if p.Message != nil && !c.Has(p.Message.Channel) {
				packets[i].Message = nil
			}
		}
	}
	for _, s := range h.stretches {
		strip(s.packets)
	}
	if h.pending != nil {
		strip(h.pending.Packets)
	}
	return changed
}

// start begins a stretch: the link to node (its pubkey) came up.
func (h *heardBuffer) start(node string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.node = node
	h.beginLocked(h.nowLocked())
}

// stop ends the running stretch: the node link went down.
func (h *heardBuffer) stop() {
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.nowLocked() // may itself end the stretch, at an earlier time
	h.node = ""
	if s := h.open(); s != nil {
		s.to, s.ended = now, true
	}
}

// read keeps a record of a received packet (a PushLogRxData frame), with its
// message if it is one of the channels'. Anything else is left alone.
func (h *heardBuffer) read(frame []byte) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if p, ok := h.channels.ParseHeard(frame); ok {
		h.addLocked(p)
	}
}

// add keeps a record, stamped now.
func (h *heardBuffer) add(p meshproto.HeardPacket) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.addLocked(p)
}

func (h *heardBuffer) addLocked(p meshproto.HeardPacket) {
	now := h.nowLocked() // first: a jump ends the stretch and starts another
	s := h.open()
	if s == nil {
		return
	}
	if h.buffered >= maxHeardBuffered {
		s.lost++
		return
	}
	p.At = now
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
	n := meshproto.HeardFit(s.packets)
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

// reading returns the channels whose messages are read, and what the relay
// asked for that was refused.
func (h *heardBuffer) reading() (channels []string, refused refusedChannels) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.channels.Names(), h.refused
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
		if b.opts.Config.Host.ShareMessages {
			l = append(l, meshproto.ListenMessages)
		}
	}
	return l
}

// agreed applies welcome.listen and welcome.heard_channels to a new session.
// Messages are read only for records the relay asked for, only if the host
// shares them, and only for names that are public channels': the relay
// can't give a key, and a name that isn't a public channel's is refused.
func (b *Bridge) agreed(s *session, welcome meshproto.Welcome) {
	offers := b.offers()
	both := func(what string) bool {
		return slices.Contains(offers, what) && slices.Contains(welcome.Listen, what)
	}
	s.pushes = both(meshproto.ListenPushes)
	s.heard = both(meshproto.ListenHeard)
	var channels meshproto.HeardChannels
	var refused refusedChannels
	if s.heard && slices.Contains(offers, meshproto.ListenMessages) {
		var notPublic, pastLimit []string
		channels, notPublic, pastLimit = meshproto.NewHeardChannels(welcome.HeardChannels)
		refused = refusedOf(notPublic, pastLimit)
	}
	changed := b.heard.setChannels(channels, refused)
	b.heard.setOn(s.heard)
	if changed { // the names, never what is said on them
		b.log.Info("public channels whose messages are reported", "channels", strings.Join(channels.Names(), " "), "refused", refused.count())
	}
}

// heardLoop sends heard messages while the session lives, one at a time: a
// message is dropped from the buffer only when the relay acknowledges it,
// and is sent again, as it was, if no acknowledgement comes (a relay with
// nobody to hand it to doesn't answer). A dead connection is the ping
// loop's to notice; what is unacknowledged then goes to the next session.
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
			acked := false
			for waiting := true; waiting; {
				select {
				case seq := <-s.heardAcks:
					acked = seq == m.Seq
					waiting = !acked
				case <-timeout.C:
					waiting = false
				case <-ctx.Done():
					timeout.Stop()
					return nil
				}
			}
			timeout.Stop()
			if acked {
				b.heard.took(m.Seq)
			}
		}
	}
}

// heardClock reads the heard clock regularly, also with no relay session,
// so a sleep is noticed, and the stretch ended, close to when it began.
func (b *Bridge) heardClock(ctx context.Context) {
	t := time.NewTicker(b.opts.HeardInterval)
	defer t.Stop()
	for {
		select {
		case <-t.C:
			b.heard.touch()
		case <-ctx.Done():
			return
		}
	}
}
