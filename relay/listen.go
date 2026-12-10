package relay

import (
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"time"

	"github.com/dpup/prefab/logging"

	"github.com/sierragridteam/sierra-meshrelay/meshproto"
)

// Listening: what reaches the relay from a node nobody holds a lease on.
//
// Without it a bridge drops every frame its node sends while no client is
// attached. With Config.Listen, a bridge that offers to (hello.listen) passes
// along two things:
//
//   - pushes: the node's binary responses, which is how an answer nobody is
//     waiting for arrives (a repeater's telemetry push). They are forwarded
//     as frames; the relay also copies the ones seen during a lease.
//   - heard: a record of each packet the node's radio received, made on the
//     bridge's machine with no payload in it.
//
// The relay keeps neither. It hands them to the Listener the embedding
// program set, which decides what they mean.

// What Config.Listen may ask for.
const (
	ListenHeard  = meshproto.ListenHeard
	ListenPushes = meshproto.ListenPushes
)

type (
	// HeardPacket is one packet a node's radio received.
	HeardPacket = meshproto.HeardPacket
	heardMsg    = meshproto.HeardMsg
)

// Push is a binary response a node sent on its own.
type Push struct {
	Gateway string
	// Pubkey is the node's key: the gateway's pinned one.
	Pubkey string
	At     time.Time
	// Tag and Data are the response's 4-byte tag and what follows it.
	Tag  [4]byte
	Data []byte
	// Leased says a client held the gateway's lease and got the frame too.
	Leased bool
}

// Heard is what one node's radio received over a stretch of listening.
type Heard struct {
	Gateway string
	Pubkey  string // the node that heard: the gateway's pinned one
	// Boot names the run of the bridge that reported it. Within one run
	// consecutive stretches of unbroken listening meet end to end; a new run
	// starts a new stretch.
	Boot string
	// From and To bound the stretch, by the relay's clock: the bridge's
	// times moved by Skew, the relay's estimate of how far the bridge's
	// clock is from its own. Packets' times (HeardPacket.At, Unix ms) are
	// moved the same way. The estimate is kept for a bridge run and changes
	// rarely; when it does, a stretch may overlap the one before or leave a
	// gap of the change.
	From, To time.Time
	Skew     time.Duration
	// Lost counts packets received in the stretch that aren't in Packets:
	// the bridge had no room to keep them, or the relay couldn't use them.
	Lost    int
	Packets []HeardPacket
}

// Listener hears what nodes send on their own. Both methods are called on
// the goroutine reading that bridge's socket, outside the relay's lock: they
// may call into the relay, and should return quickly.
type Listener interface {
	Push(Push)
	Heard(Heard)
}

// SetListener sets who hears pushes and heard packets; nil for nobody.
func (r *Relay) SetListener(l Listener) {
	r.mu.Lock()
	r.listener = l
	r.mu.Unlock()
}

// listenFor decides welcome.listen for a new bridge session: what the relay
// is configured to ask for, of what the bridge offers.
func (r *Relay) listenFor(s *bridgeSession, h *helloMsg) []string {
	var out []string
	for _, what := range []string{ListenHeard, ListenPushes} {
		if slices.Contains(r.cfg.Listen, what) && slices.Contains(h.Listen, what) {
			out = append(out, what)
		}
	}
	s.heard, s.pushes = slices.Contains(out, ListenHeard), slices.Contains(out, ListenPushes)
	return out
}

// radioLocked is the key to report a gateway's node under: its pinned key,
// while the node that is connected is that one. "" otherwise: what an
// unpinned or mismatching node sends is nobody's.
func radioLocked(g *gwState) string {
	if g.pinned == "" || g.mismatch != "" || g.node.State != NodeConnected {
		return ""
	}
	if pk, ok := meshproto.NormalizePubkey(g.node.Pubkey); !ok || pk != g.pinned {
		return ""
	}
	return g.pinned
}

// pushLocked reports frame as a Push if it is a binary response and the
// relay listens for them on this session.
func (r *Relay) pushLocked(g *gwState, b *bridgeSession, frame []byte) *Push {
	if !b.pushes || len(frame) < 6 || frame[0] != meshproto.PushBinaryResponse {
		return nil
	}
	pubkey := radioLocked(g)
	if pubkey == "" || r.listener == nil {
		return nil
	}
	p := &Push{Gateway: b.gateway, Pubkey: pubkey, At: r.now(), Data: slices.Clone(frame[6:]), Leased: g.lease != nil}
	copy(p.Tag[:], frame[2:6])
	r.m.pushes.Add(1)
	return p
}

// heardState is one gateway's bridge's progress through its heard messages.
type heardState struct {
	boot string // the bridge run the rest is about
	seq  uint64 // the last message taken
	// skew is the bridge clock's distance from the relay's, as estimated
	// for this run. A bridge's clock for these never steps, so one estimate
	// serves a whole run and its windows stay end to end.
	skew    time.Duration
	skewSet bool
	dropped int // messages dropped this run, for the log
}

// Skew estimates. A message's arrival minus its send time is the clock
// difference plus the time it took to arrive, so the smallest seen is the
// best. It is lowered when a message shows it too high by skewLower, and
// reset when one shows the clocks have drifted apart by skewReset.
const (
	skewLower = 250 * time.Millisecond
	skewReset = 5 * time.Second
)

func (h *heardState) estimate(seen time.Duration) time.Duration {
	if !h.skewSet || seen < h.skew-skewLower || seen > h.skew+skewReset {
		h.skew, h.skewSet = seen, true
	}
	return h.skew
}

// maxHeardStretch is the longest stretch one message may claim. A bridge
// that was away from the relay reports what it kept, which is hours at most;
// a longer claim is cut to this.
const maxHeardStretch = 7 * 24 * time.Hour

// bridgeHeard takes a heard message. Whatever becomes of it, a message that
// parses is acknowledged, so the bridge moves on: one the relay can't use
// would be no more usable sent again.
func (r *Relay) bridgeHeard(s *bridgeSession, data []byte) {
	if !s.heard {
		return
	}
	var m heardMsg
	if json.Unmarshal(data, &m) != nil || m.Seq == 0 || m.Boot == "" || len(m.Boot) > 64 {
		// Acknowledged if it says which it is, or the bridge would send it
		// for ever.
		var which struct {
			Seq uint64 `json:"seq"`
		}
		if json.Unmarshal(data, &which) == nil && which.Seq != 0 {
			s.conn.sendJSON(meshproto.HeardAck{Type: meshproto.TypeHeardAck, Seq: which.Seq})
		}
		logging.Warnw(r.ctx, "heard message unreadable", "gateway", s.gateway, "bytes", len(data))
		return
	}
	defer s.conn.sendJSON(meshproto.HeardAck{Type: meshproto.TypeHeardAck, Seq: m.Seq})

	now := r.now()
	r.mu.Lock()
	g := r.gws[s.gateway]
	if g == nil || g.bridge != s {
		r.mu.Unlock()
		return
	}
	st := &g.heard
	if st.boot != m.Boot {
		*st = heardState{boot: m.Boot}
	}
	if m.Seq <= st.seq {
		r.mu.Unlock()
		return // sent again: the relay already has it
	}
	st.seq = m.Seq
	l, pinned := r.listener, g.pinned
	node, okNode := meshproto.NormalizePubkey(m.Node)
	var h Heard
	why := ""
	switch {
	case l == nil:
		r.mu.Unlock()
		return
	case !okNode || pinned == "" || node != pinned:
		// Heard by a node that isn't this gateway's: nobody's.
		why = "not the gateway's node"
	default:
		var ok bool
		if h, ok = heardFrom(m, now, st); !ok {
			why = "times don't hold together"
		}
	}
	if why != "" {
		st.dropped++
		n := st.dropped
		r.mu.Unlock()
		if n == 1 || n%100 == 0 { // a bridge stuck this way sends one a minute
			logging.Warnw(r.ctx, "dropped a heard message", "gateway", s.gateway, "why", why,
				"packets", len(m.Packets), "dropped_this_run", n)
		}
		return
	}
	r.mu.Unlock()
	h.Gateway, h.Pubkey, h.Boot = s.gateway, pinned, m.Boot
	r.m.heardPackets.Add(int64(len(h.Packets)))
	l.Heard(h)
}

// heardFrom checks a heard message and moves its times to the relay's clock.
func heardFrom(m heardMsg, now time.Time, st *heardState) (Heard, bool) {
	if m.Now <= 0 || m.From <= 0 || m.From > m.To || m.To > m.Now || m.Lost < 0 ||
		len(m.Packets) > meshproto.MaxHeardPackets {
		return Heard{}, false
	}
	skew := st.estimate(now.Sub(time.UnixMilli(m.Now)))
	m.From = max(m.From, m.To-maxHeardStretch.Milliseconds())
	h := Heard{From: time.UnixMilli(m.From).Add(skew), To: time.UnixMilli(m.To).Add(skew), Skew: skew, Lost: m.Lost}
	for _, p := range m.Packets {
		if !validHeard(p) || p.At < m.From || p.At > m.To {
			h.Lost++ // received, but not usable
			continue
		}
		p.At += skew.Milliseconds()
		h.Packets = append(h.Packets, p)
	}
	return h, true
}

func validHeard(p HeardPacket) bool {
	isHex := func(s string, n int) bool {
		b, err := hex.DecodeString(s)
		return err == nil && len(b) == n && s == strings.ToLower(s)
	}
	channel := p.Kind == meshproto.PayloadGroupText || p.Kind == meshproto.PayloadGroupData
	switch {
	case !isHex(p.Hash, 8), p.Route < 0 || p.Route > 3, p.Kind < 0 || p.Kind > 15:
		return false
	case p.Hops < 0 || p.Hops > 63, p.Hops == 0 && (p.Path != "" || p.HashSize != 0):
		return false
	case p.Hops > 0 && (p.HashSize < 1 || p.HashSize > 3 || p.Hops*p.HashSize > 64 || !isHex(p.Path, p.Hops*p.HashSize)):
		return false
	case channel != (p.Channel != ""), channel && !isHex(p.Channel, 1):
		return false
	case p.SNR < -40 || p.SNR > 40, p.RSSI < -200 || p.RSSI > 50:
		return false
	}
	return true
}
