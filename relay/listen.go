package relay

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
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
//     bridge's machine. Of the payload it has only what is public:
//     an advert, which a node sends in the clear, and, with
//     Config.HeardChannels and the host's
//     leave, a public channel message's sender name, text and timestamp.
//
// The relay keeps neither. It hands them to the Listener the embedding
// program set, which decides what they mean.

// What Config.Listen may ask for.
const (
	ListenHeard  = meshproto.ListenHeard
	ListenPushes = meshproto.ListenPushes
	// listenMessages is what a bridge whose host shares public channels'
	// messages adds to hello.listen. It is answered with
	// welcome.heard_channels, not in welcome.listen.
	listenMessages = meshproto.ListenMessages
)

// What Config.HeardChannels may name.
const (
	// PublicChannelName is the firmware's built-in public channel.
	PublicChannelName = meshproto.PublicChannelName
	// MaxHeardChannels is the most channels that may be named.
	MaxHeardChannels = meshproto.MaxHeardChannels
)

type (
	// HeardPacket is one packet a node's radio received.
	HeardPacket = meshproto.HeardPacket
	// HeardMessage is a text message heard on a public channel
	// (HeardPacket.Message). The relay has checked it against the record's
	// hash, so it is what that packet said. Its text and sender name are
	// still what a stranger typed: the relay never logs them, and whoever
	// shows them must treat them as untrusted.
	HeardMessage = meshproto.HeardMessage
	heardMsg     = meshproto.HeardMsg
)

// HeardChannelNames returns the names of Config.HeardChannels the relay asks
// bridges for, and the ones it leaves out: not a public channel's name, or
// past MaxHeardChannels.
func HeardChannelNames(names []string) (asked, refused []string) {
	c, notPublic, pastLimit := meshproto.NewHeardChannels(names)
	return c.Names(), append(notPublic, pastLimit...)
}

// HeardRecord is a HeardPacket with its place in the bridge's message.
type HeardRecord struct {
	HeardPacket
	// Index is the record's place in the message as the bridge sent it. With
	// Heard's Pubkey, Boot and Seq it names the record for good.
	Index int
}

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
	// Boot names the run of the bridge that reported it and Seq numbers the
	// message within the run. A bridge sends a message again, unchanged,
	// until it is acknowledged, and the relay hands each on once; but the
	// relay forgets what it took when it restarts, so one may come twice.
	// (Pubkey, Boot, Seq) and a record's Index name a record for good; its
	// time doesn't, since Skew is estimated anew.
	Boot string
	Seq  uint64
	// From and To bound the stretch, by the relay's clock: the bridge's
	// times moved by Skew, the relay's estimate of how far the bridge's
	// clock is from its own. Packets' times (HeardPacket.At, Unix ms) are
	// moved the same way. The estimate is kept for a bridge run, so the
	// stretches of unbroken listening within a run meet end to end. It
	// changes rarely; when it does, a stretch overlaps the one before or
	// leaves a gap, by the change.
	From, To time.Time
	Skew     time.Duration
	// Lost counts packets received in the stretch that aren't in Packets:
	// the bridge had no room to keep them, or the relay couldn't use them.
	Lost int
	// The relay left out the message, or the advert and sender, that this
	// many records in Packets came with. Unverified: it didn't check against
	// the record's hash (or was on the wrong kind of record). Unasked: a
	// message that checked, of a channel the relay didn't ask the session
	// for. WrongClock: a message that checked, whose own timestamp is before
	// 2020 or more than a day ahead of the relay's clock. A sender whose
	// clock is wrong is common enough on a mesh; for now such a message is
	// left out all the same, and counted apart so that it shows.
	Unverified, Unasked, WrongClock int
	Packets                         []HeardRecord
}

// Listener hears what nodes send on their own. Both methods are called on
// the goroutine reading that bridge's socket, outside the relay's lock: they
// may call into the relay, and must return quickly (queue the work), since
// nothing else from that bridge is read meanwhile.
type Listener interface {
	Push(Push)
	// Heard takes a batch for good. On an error the relay doesn't
	// acknowledge it and the bridge sends it again, about every 45 s.
	Heard(Heard) error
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
	if s.heard && slices.Contains(h.Listen, listenMessages) {
		s.channels = r.heardChannels
	}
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

// heardState is where one run of a gateway's bridge has got to with its
// heard messages.
type heardState struct {
	seq uint64 // the last message taken
	// taking is the message the listener is being handed right now. It
	// arriving again meanwhile (the bridge reconnected and sent it on the
	// new session) is left unanswered, so it isn't handed over twice.
	taking uint64
	used   time.Time // when a message of this run last arrived
	// skew is the bridge clock's distance from the relay's, as estimated
	// for this run. A bridge's clock for these never steps, so one estimate
	// serves a whole run and its windows stay end to end.
	skew    time.Duration
	skewSet bool
	seen    []time.Duration // the last skewWindow observations
	dropped int             // messages dropped this run, for the log
}

// maxHeardRuns is how many bridge runs' states a gateway keeps: two bridges
// wrongly sharing a token take turns, and each must keep its place.
const maxHeardRuns = 4

// heardLocked returns the state for a bridge run, making room for it by
// forgetting the run longest unheard of.
func (g *gwState) heardLocked(boot string, now time.Time) *heardState {
	if g.heard == nil {
		g.heard = map[string]*heardState{}
	}
	st := g.heard[boot]
	if st == nil {
		if len(g.heard) >= maxHeardRuns {
			oldest := ""
			for b, s := range g.heard {
				if oldest == "" || s.used.Before(g.heard[oldest].used) {
					oldest = b
				}
			}
			delete(g.heard, oldest)
		}
		st = &heardState{}
		g.heard[boot] = st
	}
	st.used = now
	return st
}

// Skew estimates. A message's arrival minus its send time is the clock
// difference plus the time it took to arrive, so the smallest seen is the
// best. The estimate is lowered when a message shows it too high by
// skewLower. It is raised only when every one of the last skewWindow
// messages showed it too low by skewRaise: the clocks have drifted, which
// one message that was slow to arrive doesn't show.
const (
	skewLower  = 250 * time.Millisecond
	skewRaise  = time.Second
	skewWindow = 8
)

func (h *heardState) estimate(seen time.Duration) time.Duration {
	h.seen = append(h.seen, seen)
	if len(h.seen) > skewWindow {
		h.seen = h.seen[1:]
	}
	low := slices.Min(h.seen)
	switch {
	case !h.skewSet, seen < h.skew-skewLower:
		h.skew, h.skewSet = seen, true
	case len(h.seen) == skewWindow && low > h.skew+skewRaise:
		h.skew = low
	}
	return h.skew
}

// maxHeardStretch is the longest stretch one message may claim. A bridge
// that was away from the relay reports what it kept, which is hours at most;
// a longer claim is cut to this.
const maxHeardStretch = 7 * 24 * time.Hour

// bridgeHeard takes a heard message and acknowledges it once the listener
// has it. A message the relay can't use is acknowledged too, so the bridge
// moves on: it would be no more usable sent again. One nobody could take
// (no listener, or the listener failed) is not: the bridge sends it again.
func (r *Relay) bridgeHeard(s *bridgeSession, data []byte) {
	if !s.heard {
		return
	}
	ack := func(seq uint64) { s.conn.sendJSON(meshproto.HeardAck{Type: meshproto.TypeHeardAck, Seq: seq}) }
	var m heardMsg
	if json.Unmarshal(data, &m) != nil || m.Seq == 0 || m.Boot == "" || len(m.Boot) > 64 {
		// Acknowledged if it says which it is, or the bridge would send it
		// for ever.
		var which struct {
			Seq uint64 `json:"seq"`
		}
		if json.Unmarshal(data, &which) == nil && which.Seq != 0 {
			ack(which.Seq)
		}
		logging.Warnw(r.ctx, "heard message unreadable", "gateway", s.gateway, "bytes", len(data))
		return
	}

	now := r.now()
	r.mu.Lock()
	g := r.gws[s.gateway]
	l := r.listener
	if g == nil || g.bridge != s || l == nil {
		r.mu.Unlock()
		return
	}
	st := g.heardLocked(m.Boot, now)
	if m.Seq <= st.seq {
		r.mu.Unlock()
		ack(m.Seq) // sent again: the relay already has it
		return
	}
	if m.Seq == st.taking {
		r.mu.Unlock()
		return // being taken on another session: the bridge will ask again
	}
	pinned := g.pinned
	node, okNode := meshproto.NormalizePubkey(m.Node)
	var h Heard
	why := ""
	if !okNode || pinned == "" || node != pinned {
		// Heard by a node that isn't this gateway's: nobody's.
		why = "not the gateway's node"
	} else if hh, ok := heardFrom(m, now, st, s.channels); ok {
		h = hh
	} else {
		why = "times don't hold together"
	}
	if why != "" {
		st.seq = m.Seq
		st.dropped++
		n := st.dropped
		r.mu.Unlock()
		if n == 1 || n%100 == 0 { // a bridge stuck this way sends one a minute
			logging.Warnw(r.ctx, "dropped a heard message", "gateway", s.gateway, "why", why,
				"packets", len(m.Packets), "dropped_this_run", n)
		}
		ack(m.Seq)
		return
	}
	st.taking = m.Seq
	r.mu.Unlock()

	h.Gateway, h.Pubkey, h.Boot, h.Seq = s.gateway, pinned, m.Boot, m.Seq
	err := safely(func() error { return l.Heard(h) })
	r.mu.Lock()
	st.taking = 0
	if err == nil {
		st.seq = max(st.seq, m.Seq)
	}
	r.mu.Unlock()
	if err != nil {
		logging.Warnw(r.ctx, "the listener didn't take a heard message; the bridge will send it again",
			"gateway", s.gateway, "error", err.Error())
		return
	}
	r.m.heardPackets.Add(int64(len(h.Packets)))
	r.m.heardUnverified.Add(int64(h.Unverified))
	r.m.heardUnasked.Add(int64(h.Unasked))
	r.m.heardWrongClock.Add(int64(h.WrongClock))
	ack(m.Seq)
}

// safely runs a listener's method, turning a panic into an error: a
// listener's bug must not take the bridge's socket down with it.
func safely(fn func() error) (err error) {
	defer func() {
		if p := recover(); p != nil {
			err = fmt.Errorf("listener panicked: %v", p)
		}
	}()
	return fn()
}

// heardFrom checks a heard message and moves its times to the relay's clock.
// channels are the ones the relay asked the session for. What a record says
// of its payload is checked (verifyHeard) and left out if it fails; the
// record is kept.
func heardFrom(m heardMsg, now time.Time, st *heardState, channels []string) (Heard, bool) {
	if m.Now <= 0 || m.From <= 0 || m.From > m.To || m.To > m.Now || m.Lost < 0 ||
		len(m.Packets) > meshproto.MaxHeardPackets {
		return Heard{}, false
	}
	// In whole milliseconds, the unit of every time in the message: moved
	// by a fraction, a stretch's end could land a millisecond before the
	// packet it ends on.
	skew := st.estimate(now.Sub(time.UnixMilli(m.Now))).Truncate(time.Millisecond)
	m.From = max(m.From, m.To-maxHeardStretch.Milliseconds())
	h := Heard{From: time.UnixMilli(m.From).Add(skew), To: time.UnixMilli(m.To).Add(skew), Skew: skew, Lost: m.Lost}
	for i, p := range m.Packets {
		if !validHeard(p) || p.At < m.From || p.At > m.To {
			h.Lost++ // received, but not usable
			continue
		}
		switch verifyHeard(&p, now, channels) {
		case leftUnverified:
			h.Unverified++
		case leftUnasked:
			h.Unasked++
		case leftWrongClock:
			h.WrongClock++
		}
		p.At += skew.Milliseconds()
		h.Packets = append(h.Packets, HeardRecord{HeardPacket: p, Index: i})
	}
	return h, true
}

// verifyHeard checks what a record says of its packet's payload against the
// record's hash, and leaves out what doesn't check: the relay hands on no
// message and no advert sender on a bridge's word. It reports why it left
// something out, if it did.
//
// A message stays if it is of a channel text packet, for a channel the relay
// asked the session for, its plaintext gives the record's hash back
// (meshproto.VerifyHeardMessage) and its timestamp could be right. Its sender
// name, text and timestamp are then the relay's own reading of the
// plaintext, whatever the bridge sent in those fields. An advert stays if it
// is of an advert packet, signed by the key it announces, and hashes to the
// record's (meshproto.VerifyHeardAdvert); Sender is then read from it. A
// sender with no advert to prove it goes.
func verifyHeard(p *HeardPacket, now time.Time, channels []string) left {
	why := leftNothing
	if msg := p.Message; msg != nil {
		p.Message = nil
		m, ok := meshproto.VerifyHeardMessage(msg.Channel, msg.Plain, p.Hash)
		switch {
		case !ok, p.Kind != meshproto.PayloadGroupText, channelHash(msg.Channel) != p.Channel:
			why = leftUnverified
		case !slices.Contains(channels, msg.Channel):
			why = leftUnasked
		case m.SentAt.Before(minSentAt), m.SentAt.After(now.Add(maxSentAhead)):
			why = leftWrongClock
		default:
			p.Message = &m
		}
	}
	if p.Advert != nil || p.Sender != "" {
		sender, ok := meshproto.VerifyHeardAdvert(p.Advert, p.Hash)
		if ok && p.Kind == meshproto.PayloadAdvert {
			p.Sender = hex.EncodeToString(sender[:])
		} else {
			p.Advert, p.Sender, why = nil, "", leftUnverified
		}
	}
	return why
}

// left is why verifyHeard left something out of a record.
type left int

const (
	leftNothing    left = iota
	leftUnverified      // it didn't check against the record's hash
	leftUnasked         // a true message of a channel the relay didn't ask for
	leftWrongClock      // a true message whose timestamp can't be right
)

// A message's SentAt is its sender's clock, which the relay can't check. It
// only refuses what can't be right: a time before MeshCore existed (a clock
// never set reads so) or more than a day ahead of the relay's own. The
// message is then left out of its record, like any other the relay can't
// vouch for the form of; a sender with a clock that wrong can't be placed in
// time anyway.
var minSentAt = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)

const maxSentAhead = 24 * time.Hour

// channelHash is a public channel's 1-byte hash as a record gives it.
func channelHash(name string) string {
	key, _ := meshproto.PublicChannel(name)
	return hex.EncodeToString([]byte{meshproto.ChannelHash(key)})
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
