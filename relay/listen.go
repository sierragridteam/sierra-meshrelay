package relay

import (
	"encoding/hex"
	"encoding/json"
	"slices"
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
	Pubkey  string // the node's key: the gateway's pinned one
	// From and To bound the stretch, by the relay's clock: the bridge's
	// times shifted by the difference between its clock and the relay's
	// when the message arrived. Packets' times (HeardPacket.At, Unix ms)
	// are shifted the same way. Skew is that shift.
	From, To time.Time
	Skew     time.Duration
	// Lost counts packets received in the stretch that the bridge had no
	// room to keep.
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
	if g.pinned == "" || g.mismatch != "" || g.node.State != NodeConnected || g.node.Pubkey != g.pinned {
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

// maxHeardSkew is the most a bridge's clock is corrected by. Past it the
// times can't be trusted and the message is dropped.
const maxHeardSkew = 24 * time.Hour

// maxHeardStretch is the longest stretch one message may claim: a bridge
// that was away from the relay reports what it kept, which is hours at most.
const maxHeardStretch = 7 * 24 * time.Hour

func (r *Relay) bridgeHeard(s *bridgeSession, data []byte) {
	if !s.heard {
		return
	}
	var m heardMsg
	if json.Unmarshal(data, &m) != nil {
		return
	}
	now := r.now()
	r.mu.Lock()
	var pubkey string
	if g := r.gws[s.gateway]; g != nil && g.bridge == s {
		pubkey = radioLocked(g)
	}
	l := r.listener
	r.mu.Unlock()
	if l == nil {
		return
	}
	h, ok := heardFrom(m, now)
	if !ok || pubkey == "" {
		// A stretch reported after the node changed or went can't be pinned
		// on a radio; nothing is said about it, which reads as not listening.
		logging.Warnw(r.ctx, "dropped a heard message", "gateway", s.gateway, "well_formed", ok, "packets", len(m.Packets))
		return
	}
	h.Gateway, h.Pubkey = s.gateway, pubkey
	r.m.heardPackets.Add(int64(len(h.Packets)))
	l.Heard(h)
}

// heardFrom checks a heard message and moves its times to the relay's clock.
func heardFrom(m heardMsg, now time.Time) (Heard, bool) {
	skew := now.Sub(time.UnixMilli(m.Now))
	if m.Now == 0 || skew.Abs() > maxHeardSkew {
		return Heard{}, false
	}
	if skew.Abs() < 2*time.Second {
		skew = 0 // a clock this close is right; the rest is the network
	}
	if m.From > m.To || m.To > m.Now || m.Now-m.From > maxHeardStretch.Milliseconds() ||
		m.Lost < 0 || len(m.Packets) > meshproto.MaxHeardPackets {
		return Heard{}, false
	}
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
		return err == nil && len(b) == n
	}
	switch {
	case !isHex(p.Hash, 8), p.Route < 0 || p.Route > 3, p.Kind < 0 || p.Kind > 15:
		return false
	case p.Hops < 0 || p.Hops > 63, p.Hops > 0 && (p.HashSize < 1 || p.HashSize > 3):
		return false
	case p.Hops == 0 && p.Path != "", p.Hops > 0 && !isHex(p.Path, p.Hops*p.HashSize):
		return false
	case p.Channel != "" && !isHex(p.Channel, 1), p.SNR < -40 || p.SNR > 40, p.RSSI < -200 || p.RSSI > 50:
		return false
	}
	return true
}
