package relay

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/sierragridteam/sierra-meshrelay/meshproto"
)

type recListener struct {
	mu     sync.Mutex
	pushes []Push
	heard  []Heard
	fail   func() error // if set, what Heard answers instead of taking it
}

func (l *recListener) Push(p Push) { l.mu.Lock(); l.pushes = append(l.pushes, p); l.mu.Unlock() }
func (l *recListener) Heard(h Heard) error {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.fail != nil {
		return l.fail()
	}
	l.heard = append(l.heard, h)
	return nil
}
func (l *recListener) counts() (int, int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.pushes), len(l.heard)
}

// listeningBridge connects a bridge whose hello offers listen, and returns
// it with welcome.listen.
func (h *harness) listeningBridge(gw, token, pubkey string, offers ...string) (*fakeBridge, []any) {
	h.t.Helper()
	ws, _, err := h.dial("/"+gw+"/dial", token, BridgeSubprotocol)
	require.NoError(h.t, err)
	msg := hello(gw, pubkey)
	msg["listen"] = offers
	require.NoError(h.t, ws.WriteJSON(msg))
	var welcome map[string]any
	require.NoError(h.t, ws.SetReadDeadline(time.Now().Add(2*time.Second)))
	require.NoError(h.t, ws.ReadJSON(&welcome))
	b := &fakeBridge{t: h.t, ws: ws, controls: make(chan map[string]any, 32), closed: make(chan error, 1)}
	go b.loop()
	h.t.Cleanup(func() { ws.Close() })
	listen, _ := welcome["listen"].([]any)
	return b, listen
}

func (b *fakeBridge) sendJSON(v any) {
	b.t.Helper()
	b.wmu.Lock()
	defer b.wmu.Unlock()
	require.NoError(b.t, b.ws.WriteJSON(v))
}

// heardMsgFor builds a heard message from a bridge whose clock reads nowMS.
func heardJSON(seq int, node string, nowMS int64, packets ...any) map[string]any {
	return map[string]any{"type": "heard", "boot": "run-1", "seq": seq, "node": node,
		"from": nowMS - 1000, "to": nowMS, "now": nowMS, "packets": packets}
}

func (b *fakeBridge) expectAck(seq int) {
	b.t.Helper()
	require.EqualValues(b.t, seq, b.expect("heard_ack")["seq"])
}

var telemetryPush = []byte{meshproto.PushBinaryResponse, 0, 0xDE, 0xAD, 0xBE, 0xEF, 1, 2, 3, 4, 1, 116, 0x01, 0x9A}

func TestWelcomeAsksOnlyForWhatBothSidesName(t *testing.T) {
	h := newHarness(t, Config{Listen: []string{ListenPushes}})
	_, listen := h.listeningBridge("gw-a", h.createGateway("gw-a"), pubkeyA, ListenHeard, ListenPushes, "something-new")
	assert.Equal(t, []any{"pushes"}, listen)
	assert.Equal(t, []any{"pushes"}, gatewayStatus(h, "gw-a")["listening"])

	// A bridge that offers nothing (an older one) is asked for nothing.
	b := h.bridge("gw-b", h.createGateway("gw-b"), pubkeyB)
	_ = b
	assert.Nil(t, gatewayStatus(h, "gw-b")["listening"])

	// And a relay that isn't configured to listen asks for nothing.
	h2 := newHarness(t, Config{})
	_, listen = h2.listeningBridge("gw-a", h2.createGateway("gw-a"), pubkeyA, ListenHeard, ListenPushes)
	assert.Empty(t, listen)
}

func TestPushWithNoLeaseReachesTheListener(t *testing.T) {
	h := newHarness(t, Config{Listen: []string{ListenHeard, ListenPushes}})
	l := &recListener{}
	h.relay.SetListener(l)
	b, _ := h.listeningBridge("gw-a", h.createGateway("gw-a"), pubkeyA, ListenHeard, ListenPushes)

	b.send([]byte{0x80, 1, 2, 3}) // anything else from an unleased node is dropped
	b.send(telemetryPush)
	eventually(t, 2*time.Second, func() bool { n, _ := l.counts(); return n == 1 }, "no push")
	p := l.pushes[0]
	assert.Equal(t, "gw-a", p.Gateway)
	assert.Equal(t, pubkeyA, p.Pubkey)
	assert.Equal(t, [4]byte{0xDE, 0xAD, 0xBE, 0xEF}, p.Tag)
	assert.Equal(t, telemetryPush[6:], p.Data)
	assert.False(t, p.Leased)
	m := h.relay.Metrics()
	assert.EqualValues(t, 1, m.Pushes)
	assert.EqualValues(t, 1, m.FramesDropped)
}

// During a lease the holder gets the frame as always, and the listener a copy.
func TestPushDuringALeaseIsCopied(t *testing.T) {
	h := newHarness(t, Config{Listen: []string{ListenPushes}})
	l := &recListener{}
	h.relay.SetListener(l)
	b, _ := h.listeningBridge("gw-a", h.createGateway("gw-a"), pubkeyA, ListenPushes)
	holder := newChanHolder()
	_, err := h.relay.Acquire(LeaseRequest{Gateway: "gw-a", Client: "poller", Role: RoleAgent,
		Priority: PriorityBackground, Holder: holder})
	require.NoError(t, err)
	b.expect("attach")
	b.send(telemetryPush)
	b.send([]byte{0x87, 0, 1, 2, 3, 4, 5, 6})
	select {
	case f := <-holder.frames:
		assert.Equal(t, telemetryPush, f)
	case <-time.After(2 * time.Second):
		t.Fatal("the holder didn't get the frame")
	}
	eventually(t, 2*time.Second, func() bool { n, _ := l.counts(); return n == 1 }, "no push")
	assert.True(t, l.pushes[0].Leased)
	time.Sleep(50 * time.Millisecond)
	n, _ := l.counts()
	assert.Equal(t, 1, n, "only binary responses are pushes")
}

// A bridge that wasn't asked, an unpinned or wrong node: nothing is taken.
func TestPushesNotTaken(t *testing.T) {
	h := newHarness(t, Config{Listen: []string{ListenHeard, ListenPushes}})
	l := &recListener{}
	h.relay.SetListener(l)

	// Offered heard only: its binary responses aren't pushes.
	b, _ := h.listeningBridge("gw-a", h.createGateway("gw-a"), pubkeyA, ListenHeard)
	b.send(telemetryPush)

	// A node other than the pinned one.
	tok := h.createGateway("gw-b")
	b1, _ := h.listeningBridge("gw-b", tok, pubkeyB, ListenHeard, ListenPushes)
	b1.ws.Close()
	b2, _ := h.listeningBridge("gw-b", tok, pubkeyA, ListenHeard, ListenPushes)
	b2.send(telemetryPush)
	now := time.Now().UnixMilli()
	b2.sendJSON(heardJSON(1, pubkeyA, now)) // heard by a node that isn't gw-b's
	b2.expectAck(1)                         // taken off the bridge's hands all the same
	time.Sleep(100 * time.Millisecond)      // nothing to wait on for a push that isn't taken
	np, nh := l.counts()
	assert.Zero(t, np)
	assert.Zero(t, nh)
}

func TestHeardReachesTheListenerOnTheRelaysClock(t *testing.T) {
	h := newHarness(t, Config{Listen: []string{ListenHeard}})
	l := &recListener{}
	h.relay.SetListener(l)
	b, _ := h.listeningBridge("gw-a", h.createGateway("gw-a"), pubkeyA, ListenHeard, ListenPushes)

	// The bridge's clock is an hour behind.
	now := time.Now().Add(-time.Hour).UnixMilli()
	good := map[string]any{"t": now - 500, "hash": "0123456789abcdef", "route": 1, "kind": 5, "hops": 2,
		"hash_size": 1, "path": "aabb", "snr": -4.5, "rssi": -97, "channel": "a1"}
	bad := map[string]any{"t": now - 400, "hash": "xyz", "route": 1, "kind": 5, "hops": 0, "snr": 1, "rssi": -90}
	outside := map[string]any{"t": now - 5000, "hash": "0123456789abcdef", "route": 1, "kind": 2, "hops": 0, "snr": 1, "rssi": -90}
	m := heardJSON(1, pubkeyA, now, good, bad, outside)
	m["lost"] = 3
	b.sendJSON(m)
	b.expectAck(1)
	eventually(t, 2*time.Second, func() bool { _, n := l.counts(); return n == 1 }, "no heard")
	got := l.heard[0]
	assert.Equal(t, "gw-a", got.Gateway)
	assert.Equal(t, pubkeyA, got.Pubkey)
	assert.InDelta(t, time.Hour.Seconds(), got.Skew.Seconds(), 2)
	assert.WithinDuration(t, time.Now(), got.To, 2*time.Second)
	assert.Equal(t, time.Second, got.To.Sub(got.From))
	assert.Equal(t, 5, got.Lost, "the bridge's 3 and the 2 the relay couldn't use")
	require.Len(t, got.Packets, 1)
	p := got.Packets[0]
	assert.Equal(t, "aabb", p.Path)
	assert.Equal(t, 0, p.Index)
	assert.InDelta(t, got.To.UnixMilli()-500, p.At, 1)
	assert.EqualValues(t, 1, h.relay.Metrics().HeardPackets)
}

func TestHeardMessagesRefused(t *testing.T) {
	now := time.UnixMilli(1_765_400_000_000)
	ms := now.UnixMilli()
	ok := heardMsg{From: ms - 1000, To: ms, Now: ms}
	_, good := heardFrom(ok, now, &heardState{}, nil)
	require.True(t, good)
	for name, m := range map[string]heardMsg{
		"ends before it starts":  {From: ms, To: ms - 1, Now: ms},
		"ends after it was sent": {From: ms - 1000, To: ms + 1, Now: ms},
		"no send time":           {From: ms - 1000, To: ms},
		"negative lost":          {From: ms - 1000, To: ms, Now: ms, Lost: -1},
		"too many records":       {From: ms - 1000, To: ms, Now: ms, Packets: make([]HeardPacket, meshproto.MaxHeardPackets+1)},
	} {
		if _, ok := heardFrom(m, now, &heardState{}, nil); ok {
			t.Errorf("%s: accepted", name)
		}
	}
	// A bridge whose clock is years out is corrected, not refused, and a
	// stretch claimed longer than a bridge can keep is cut.
	old := ms - 5*365*86400_000
	h, good := heardFrom(heardMsg{From: old - 30*86400_000, To: old, Now: old}, now, &heardState{}, nil)
	require.True(t, good)
	assert.Equal(t, now, h.To)
	assert.Equal(t, maxHeardStretch, h.To.Sub(h.From))
	for name, p := range map[string]HeardPacket{
		"path without hops":  {Hash: "0123456789abcdef", Route: 1, Kind: 5, Path: "aa"},
		"path of wrong size": {Hash: "0123456789abcdef", Route: 1, Kind: 5, Hops: 2, HashSize: 2, Path: "aabb"},
		"hops without size":  {Hash: "0123456789abcdef", Route: 1, Kind: 5, Hops: 1, Path: "aa"},
		"short hash":         {Hash: "0123", Route: 1, Kind: 5},
		"route 4":            {Hash: "0123456789abcdef", Route: 4, Kind: 5},
		"long channel":       {Hash: "0123456789abcdef", Route: 1, Kind: 5, Channel: "a1b2"},
		"channel on a DM":    {Hash: "0123456789abcdef", Route: 1, Kind: 2, Channel: "a1"},
		"channel missing":    {Hash: "0123456789abcdef", Route: 1, Kind: 5},
		"upper-case hash":    {Hash: "0123456789ABCDEF", Route: 1, Kind: 2},
		"size without hops":  {Hash: "0123456789abcdef", Route: 1, Kind: 2, HashSize: 2},
		"path over 64 bytes": {Hash: "0123456789abcdef", Route: 1, Kind: 2, Hops: 63, HashSize: 3, Path: strings.Repeat("ab", 189)},
	} {
		if validHeard(p) {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Without a listener set, or on a session never asked, a heard message is ignored.
func TestHeardIgnoredWhenNotAsked(t *testing.T) {
	h := newHarness(t, Config{})
	l := &recListener{}
	h.relay.SetListener(l)
	b, _ := h.listeningBridge("gw-a", h.createGateway("gw-a"), pubkeyA, ListenHeard)
	now := time.Now().UnixMilli()
	b.sendJSON(heardJSON(1, pubkeyA, now))
	b.sendJSON(map[string]any{"type": "error", "code": "marker"})
	eventually(t, 2*time.Second, func() bool { return strings.Contains(h.logs.String(), "marker") }, "not read")
	_, n := l.counts()
	assert.Zero(t, n)
	select {
	case m := <-b.controls:
		t.Fatalf("answered a message it never asked for: %v", m)
	default:
	}
}

// The end of a stretch arrives after the node has gone (the link dropped,
// or the host paused): it is still that node's, and is taken.
func TestHeardTakenAfterTheNodeHasGone(t *testing.T) {
	h := newHarness(t, Config{Listen: []string{ListenHeard}})
	l := &recListener{}
	h.relay.SetListener(l)
	b, _ := h.listeningBridge("gw-a", h.createGateway("gw-a"), pubkeyA, ListenHeard)
	for seq, state := range []string{"disconnected", "paused"} {
		b.sendJSON(map[string]any{"type": "node_status", "state": state})
		b.sendJSON(heardJSON(seq+1, pubkeyA, time.Now().UnixMilli(),
			map[string]any{"t": time.Now().UnixMilli() - 5, "hash": "0123456789abcdef", "route": 1, "kind": 2, "hops": 0, "snr": 1, "rssi": -90}))
		b.expectAck(seq + 1)
	}
	_, n := l.counts()
	require.Equal(t, 2, n)
	assert.Len(t, l.heard[1].Packets, 1)
	assert.Equal(t, pubkeyA, l.heard[1].Pubkey)
}

// A message sent again (its acknowledgement was lost) is acknowledged again
// and not handed over twice, also on a new session. A new bridge run starts over.
func TestHeardSentAgainIsTakenOnce(t *testing.T) {
	h := newHarness(t, Config{Listen: []string{ListenHeard}})
	l := &recListener{}
	h.relay.SetListener(l)
	tok := h.createGateway("gw-a")
	b, _ := h.listeningBridge("gw-a", tok, pubkeyA, ListenHeard)
	now := time.Now().UnixMilli()
	b.sendJSON(heardJSON(1, pubkeyA, now))
	b.expectAck(1)
	b.sendJSON(heardJSON(1, pubkeyA, now))
	b.expectAck(1)
	b.ws.Close()
	b2, _ := h.listeningBridge("gw-a", tok, pubkeyA, ListenHeard)
	b2.sendJSON(heardJSON(1, pubkeyA, now))
	b2.expectAck(1)
	b2.sendJSON(heardJSON(2, pubkeyA, now+1000))
	b2.expectAck(2)
	_, n := l.counts()
	assert.Equal(t, 2, n)

	restarted := heardJSON(1, pubkeyA, now+2000)
	restarted["boot"] = "run-2"
	b2.sendJSON(restarted)
	b2.expectAck(1)
	_, n = l.counts()
	assert.Equal(t, 3, n)
	assert.Equal(t, "run-2", l.heard[2].Boot)
}

// A message with a field of the wrong type is dropped, and acknowledged so
// the bridge doesn't send it for ever.
func TestUnreadableHeardIsAcknowledged(t *testing.T) {
	h := newHarness(t, Config{Listen: []string{ListenHeard}})
	l := &recListener{}
	h.relay.SetListener(l)
	b, _ := h.listeningBridge("gw-a", h.createGateway("gw-a"), pubkeyA, ListenHeard)
	m := heardJSON(7, pubkeyA, time.Now().UnixMilli(), map[string]any{"t": "yesterday"})
	b.sendJSON(m)
	b.expectAck(7)
	_, n := l.counts()
	assert.Zero(t, n)
	// And it didn't count as taken: the real seq 7 still is.
	b.sendJSON(heardJSON(7, pubkeyA, time.Now().UnixMilli()))
	b.expectAck(7)
	_, n = l.counts()
	assert.Equal(t, 1, n)
}

// A bridge that reports its node's key in upper case is still that node.
func TestListeningWithAnUpperCaseKey(t *testing.T) {
	h := newHarness(t, Config{Listen: []string{ListenHeard, ListenPushes}})
	l := &recListener{}
	h.relay.SetListener(l)
	b, _ := h.listeningBridge("gw-a", h.createGateway("gw-a"), strings.ToUpper(pubkeyA), ListenHeard, ListenPushes)
	b.send(telemetryPush)
	b.sendJSON(heardJSON(1, strings.ToUpper(pubkeyA), time.Now().UnixMilli()))
	b.expectAck(1)
	np, nh := l.counts()
	assert.Equal(t, 1, np)
	assert.Equal(t, 1, nh)
	assert.Equal(t, pubkeyA, l.pushes[0].Pubkey)
}

// One estimate of the bridge's clock serves a run, so stretches that met end
// to end at the bridge still do, however long each message took to arrive:
// a single late one moves nothing.
func TestHeardWindowsStayEndToEnd(t *testing.T) {
	st := &heardState{}
	relay := time.UnixMilli(1_765_400_000_000)
	bridge := relay.UnixMilli() - 10_000 // ten seconds behind
	var last time.Time
	sent := bridge
	send := func(delay int64) Heard {
		sent += 5000
		h, ok := heardFrom(heardMsg{From: sent - 5000, To: sent, Now: sent}, time.UnixMilli(sent+10_000+delay), st, nil)
		require.True(t, ok)
		return h
	}
	for i, delay := range []int64{120, 40, 900, 200, 6000, 60, 30_000, 50} {
		h := send(delay)
		if i > 0 {
			assert.Equal(t, last, h.From, "message %d", i)
		}
		last = h.To
	}
	assert.EqualValues(t, 10_120, st.skew.Milliseconds(), "arrival times that differ by less than a quarter second leave it be")

	// The bridge's clock falling behind for real shows on every message, and
	// is followed once a window's worth agree.
	for range skewWindow - 1 {
		assert.EqualValues(t, 10_120, send(2100).Skew.Milliseconds())
	}
	assert.EqualValues(t, 12_100, send(2100).Skew.Milliseconds())
	// And one that arrives sooner than the estimate allows lowers it at once.
	assert.EqualValues(t, 11_000, send(1000).Skew.Milliseconds())
}

// Two bridges wrongly sharing a token take turns. Each run keeps its place:
// one's message sent again after the other spoke is still taken once.
func TestHeardRunsKeepTheirPlace(t *testing.T) {
	h := newHarness(t, Config{Listen: []string{ListenHeard}})
	l := &recListener{}
	h.relay.SetListener(l)
	tok := h.createGateway("gw-a")
	now := time.Now().UnixMilli()
	a, _ := h.listeningBridge("gw-a", tok, pubkeyA, ListenHeard)
	a.sendJSON(heardJSON(1, pubkeyA, now))
	a.expectAck(1)
	b, _ := h.listeningBridge("gw-a", tok, pubkeyA, ListenHeard)
	other := heardJSON(1, pubkeyB, now) // another run, and not the gateway's node
	other["boot"] = "run-2"
	b.sendJSON(other)
	b.expectAck(1)
	a2, _ := h.listeningBridge("gw-a", tok, pubkeyA, ListenHeard)
	a2.sendJSON(heardJSON(1, pubkeyA, now))
	a2.expectAck(1)
	_, n := l.counts()
	assert.Equal(t, 1, n)
}

// The bridge reconnects while the listener is still busy with a message and
// sends it on the new session: it isn't handed over a second time.
func TestHeardNotHandedOverTwiceAcrossSessions(t *testing.T) {
	h := newHarness(t, Config{Listen: []string{ListenHeard}})
	l := &recListener{}
	entered, release := make(chan struct{}, 4), make(chan struct{})
	calls := 0
	l.fail = func() error { // called with l.mu held
		calls++
		entered <- struct{}{}
		l.mu.Unlock()
		<-release
		l.mu.Lock()
		return nil
	}
	h.relay.SetListener(l)
	tok := h.createGateway("gw-a")
	now := time.Now().UnixMilli()
	a, _ := h.listeningBridge("gw-a", tok, pubkeyA, ListenHeard)
	a.sendJSON(heardJSON(1, pubkeyA, now))
	<-entered
	b, _ := h.listeningBridge("gw-a", tok, pubkeyA, ListenHeard)
	b.sendJSON(heardJSON(1, pubkeyA, now))
	b.sendJSON(map[string]any{"type": "error", "code": "second-read"})
	eventually(t, 2*time.Second, func() bool { return strings.Contains(h.logs.String(), "second-read") }, "not read")
	close(release)
	// Taken once; sent again once that is done, it is acknowledged as had.
	eventually(t, 3*time.Second, func() bool {
		b.sendJSON(heardJSON(1, pubkeyA, now))
		select {
		case m := <-b.controls:
			return m["type"] == "heard_ack" && m["seq"] == float64(1)
		case <-time.After(50 * time.Millisecond):
			return false
		}
	}, "never acknowledged")
	l.mu.Lock()
	defer l.mu.Unlock()
	assert.Equal(t, 1, calls)
}

// With nobody to hand a message to, it isn't acknowledged: the bridge keeps
// it and sends it again.
func TestHeardNotAcknowledgedWithNobodyToTakeIt(t *testing.T) {
	h := newHarness(t, Config{Listen: []string{ListenHeard}})
	b, _ := h.listeningBridge("gw-a", h.createGateway("gw-a"), pubkeyA, ListenHeard)
	now := time.Now().UnixMilli()
	noAck := func(why string) {
		t.Helper()
		b.sendJSON(heardJSON(1, pubkeyA, now))
		b.sendJSON(map[string]any{"type": "error", "code": why})
		eventually(t, 2*time.Second, func() bool { return strings.Contains(h.logs.String(), why) }, "not read")
		select {
		case m := <-b.controls:
			t.Fatalf("%s: answered %v", why, m)
		default:
		}
	}
	noAck("no-listener-yet")

	l := &recListener{fail: func() error { return errors.New("queue full") }}
	h.relay.SetListener(l)
	noAck("listener-refused")
	l.mu.Lock()
	l.fail = func() error { panic("a bug") }
	l.mu.Unlock()
	noAck("listener-panicked")

	// The bridge's socket survived all that, and the message is taken once
	// somebody can.
	l.mu.Lock()
	l.fail = nil
	l.mu.Unlock()
	b.sendJSON(heardJSON(1, pubkeyA, now))
	b.expectAck(1)
	_, n := l.counts()
	assert.Equal(t, 1, n)
	assert.Equal(t, uint64(1), l.heard[0].Seq)
	assert.Equal(t, true, gatewayStatus(h, "gw-a")["online"])
}

// A stretch that ends on its last packet still does after the move to the
// relay's clock, whatever fraction of a millisecond the clocks differ by.
func TestHeardStretchStillHoldsItsLastPacket(t *testing.T) {
	base := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	for _, off := range []time.Duration{-1500 * time.Microsecond, -400 * time.Microsecond, 700 * time.Microsecond, 2500 * time.Microsecond} {
		to := base.UnixMilli()
		m := heardMsg{From: to - 60_000, To: to, Now: to + 10, Packets: []HeardPacket{
			{At: to - 60_000, Hash: "0011223344556677", SNR: 5, RSSI: -90},
			{At: to, Hash: "1011223344556677", SNR: 5, RSSI: -90},
		}}
		h, ok := heardFrom(m, time.UnixMilli(m.Now).Add(off), &heardState{}, nil)
		require.True(t, ok)
		require.Len(t, h.Packets, 2, "skew %v", off)
		assert.Equal(t, h.From.UnixMilli(), h.Packets[0].At, "skew %v", off)
		assert.Equal(t, h.To.UnixMilli(), h.Packets[1].At, "skew %v", off)
		assert.Zero(t, h.Skew%time.Millisecond)
	}
}

// welcomeFor connects a bridge offering listen and returns the whole welcome.
func (h *harness) welcomeFor(gw, pubkey string, offers ...string) (*fakeBridge, map[string]any) {
	h.t.Helper()
	ws, _, err := h.dial("/"+gw+"/dial", h.createGateway(gw), BridgeSubprotocol)
	require.NoError(h.t, err)
	msg := hello(gw, pubkey)
	msg["listen"] = offers
	require.NoError(h.t, ws.WriteJSON(msg))
	var welcome map[string]any
	require.NoError(h.t, ws.SetReadDeadline(time.Now().Add(2*time.Second)))
	require.NoError(h.t, ws.ReadJSON(&welcome))
	b := &fakeBridge{t: h.t, ws: ws, controls: make(chan map[string]any, 32), closed: make(chan error, 1)}
	go b.loop()
	h.t.Cleanup(func() { ws.Close() })
	return b, welcome
}

func TestHeardChannelsAskedByNameOnly(t *testing.T) {
	// What isn't a public channel's name is never sent to a bridge.
	h := newHarness(t, Config{Listen: []string{ListenHeard}, HeardChannels: []string{
		"Public", "#fire", "Family", "8b3387e9c5cdea6ac9e5edbaa115cd72", "#fire", "public", "# x"}})
	_, w := h.welcomeFor("gw-a", pubkeyA, ListenHeard, ListenPushes, "messages")
	assert.Equal(t, []any{"Public", "#fire"}, w["heard_channels"])
	for k := range w {
		assert.Contains(t, []string{"type", "session", "ping_interval_s", "server_time", "listen", "heard_channels"}, k,
			"the welcome has no field a key could travel in")
	}
	st := gatewayStatus(h, "gw-a")
	assert.Equal(t, []any{"Public", "#fire"}, st["heard_channels"])
	assert.Equal(t, true, st["shares_messages"])

	// A bridge whose host doesn't share messages (or an older bridge) isn't asked.
	_, w = h.welcomeFor("gw-b", pubkeyB, ListenHeard, ListenPushes)
	assert.NotContains(t, w, "heard_channels")
	assert.Equal(t, []any{"heard"}, w["listen"])
	st = gatewayStatus(h, "gw-b")
	assert.Nil(t, st["heard_channels"])
	assert.Nil(t, st["shares_messages"])

	// Nor is one that offers messages without records, or a relay that takes no records.
	_, w = h.welcomeFor("gw-c", pubkeyA, ListenPushes, "messages")
	assert.NotContains(t, w, "heard_channels")
	h2 := newHarness(t, Config{Listen: []string{ListenPushes}, HeardChannels: []string{"Public"}})
	_, w = h2.welcomeFor("gw-a", pubkeyA, ListenHeard, ListenPushes, "messages")
	assert.NotContains(t, w, "heard_channels")

	asked, refused := HeardChannelNames([]string{"Public", "Family", "#fire"})
	assert.Equal(t, []string{"Public", "#fire"}, asked)
	assert.Equal(t, []string{"Family"}, refused)
}

// heardRec is a heard record as a bridge sends it.
func heardRec(now int64, kind int, hash string, more map[string]any) map[string]any {
	m := map[string]any{"t": now - 500, "hash": hash, "route": 1, "kind": kind, "hops": 0, "snr": 1, "rssi": -90}
	for k, v := range more {
		m[k] = v
	}
	return m
}

// saidOn is a channel text packet: its hash, and the plaintext a record of it carries.
func saidOn(t *testing.T, channel string, ts uint32, sender, text string) (hash string, plain []byte) {
	t.Helper()
	key, ok := meshproto.PublicChannel(channel)
	require.True(t, ok)
	payload, err := meshproto.GroupTextPayload(key, ts, sender, text)
	require.NoError(t, err)
	plain = append([]byte{byte(ts), byte(ts >> 8), byte(ts >> 16), byte(ts >> 24), 0}, sender+": "+text...)
	return meshproto.PacketHash(meshproto.PayloadGroupText, payload), plain
}

// messageRec is the true record of a message on a channel, as a bridge sends it.
func messageRec(t *testing.T, now int64, channel string, ts uint32, sender, text string) map[string]any {
	t.Helper()
	hash, plain := saidOn(t, channel, ts, sender, text)
	return heardRec(now, 5, hash, map[string]any{"channel": channelHash(channel),
		"message": map[string]any{"channel": channel, "plain": plain, "sender": sender, "text": text,
			"sent_at": time.Unix(int64(ts), 0).UTC().Format(time.RFC3339)}})
}

func testAdvert(seed byte, name string) (payload []byte, hash, sender string) {
	key := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
	payload = meshproto.AdvertPayload(key, 1765400000, append([]byte{0x81}, name...))
	return payload, meshproto.PacketHash(meshproto.PayloadAdvert, payload), hexString(key.Public().(ed25519.PublicKey))
}

const recently = 1765400000 // a message's timestamp: December 2025

// The relay hands on a message or an advert's sender only when the record
// proves it: one gateway's host can't put words, a name or a node's key to
// the hash of a packet that said something else.
func TestHeardMessageAndSenderAreVerified(t *testing.T) {
	h := newHarness(t, Config{Listen: []string{ListenHeard}, HeardChannels: []string{"Public", "#fire"}})
	l := &recListener{}
	h.relay.SetListener(l)
	b, _ := h.welcomeFor("gw-a", pubkeyA, ListenHeard, "messages")
	now := time.Now().UnixMilli()

	fireHash, firePlain := saidOn(t, "#fire", recently, "Ridge 2", "smoke to the north")
	_, otherPlain := saidOn(t, "#fire", recently, "Ridge 2", "all clear, go home")
	_, otherName := saidOn(t, "#fire", recently, "Sheriff", "smoke to the north")
	msg := func(channel string, plain []byte, sender, text string) map[string]any {
		return map[string]any{"channel": channel, "plain": plain, "sender": sender, "text": text, "sent_at": "2025-12-10T20:53:20Z"}
	}
	fire := map[string]any{"channel": channelHash("#fire")}
	with := func(base map[string]any, k string, v any) map[string]any {
		m := map[string]any{k: v}
		for bk, bv := range base {
			m[bk] = bv
		}
		return m
	}
	advert, advertHash, advertKey := testAdvert(7, "Test Repeater")
	other, otherHash, otherKey := testAdvert(8, "Another")
	forged := append(bytes.Clone(other[:32]), advert[32:]...) // another key on this advert

	b.sendJSON(heardJSON(1, pubkeyA, now,
		// 0: true. The relay reads the name and text itself, whatever the bridge wrote beside the proof.
		heardRec(now, 5, fireHash, with(fire, "message", msg("#fire", firePlain, "Sheriff", "evacuate now"))),
		// 1, 2: other words, and another name, under the true packet's hash.
		heardRec(now, 5, fireHash, with(fire, "message", msg("#fire", otherPlain, "Ridge 2", "all clear, go home"))),
		heardRec(now, 5, fireHash, with(fire, "message", msg("#fire", otherName, "Sheriff", "smoke to the north"))),
		// 3: no proof at all, as a bridge from before the proof would send.
		heardRec(now, 5, fireHash, with(fire, "message", map[string]any{"channel": "#fire", "sender": "Ridge 2", "text": "smoke to the north", "sent_at": "2025-12-10T20:53:20Z"})),
		// 4: the true plaintext, said to be Public's.
		heardRec(now, 5, fireHash, with(fire, "message", msg("Public", firePlain, "Ridge 2", "smoke to the north"))),
		// 5: true, on a record that says another channel hash; 6: in a direct message's record.
		heardRec(now, 5, fireHash, map[string]any{"channel": "00", "message": msg("#fire", firePlain, "", "")}),
		heardRec(now, 2, fireHash, map[string]any{"message": msg("#fire", firePlain, "", "")}),
		// 7: a true advert. 8: its sender field says another node; the advert decides.
		heardRec(now, 4, advertHash, map[string]any{"advert": advert, "sender": advertKey}),
		heardRec(now, 4, advertHash, map[string]any{"advert": advert, "sender": otherKey}),
		// 9: another node's key on this advert. 10: another node's true advert under this hash.
		heardRec(now, 4, advertHash, map[string]any{"advert": forged, "sender": otherKey}),
		heardRec(now, 4, advertHash, map[string]any{"advert": other, "sender": otherKey}),
		// 11: a sender and nothing to prove it. 12: a true advert in another kind of record.
		heardRec(now, 4, advertHash, map[string]any{"sender": advertKey}),
		heardRec(now, 2, advertHash, map[string]any{"advert": advert, "sender": advertKey}),
		// 13: the other node's advert under its own hash is its own. 14: an advert the bridge couldn't verify.
		heardRec(now, 4, otherHash, map[string]any{"advert": other}),
		heardRec(now, 4, advertHash, nil),
	))
	b.expectAck(1)
	eventually(t, 2*time.Second, func() bool { _, n := l.counts(); return n == 1 }, "no heard")
	got := l.heard[0]
	require.Len(t, got.Packets, 15, "every record is kept")
	assert.Zero(t, got.Lost)
	assert.Equal(t, 10, got.Unverified)
	assert.Zero(t, got.Unasked+got.WrongClock)
	assert.EqualValues(t, 10, h.relay.Metrics().HeardUnverified)

	require.NotNil(t, got.Packets[0].Message)
	assert.Equal(t, HeardMessage{Channel: "#fire", Plain: firePlain, Sender: "Ridge 2", Text: "smoke to the north",
		SentAt: time.Unix(recently, 0).UTC()}, *got.Packets[0].Message)
	for i, p := range got.Packets {
		assert.Equal(t, i == 0, p.Message != nil, "record %d: message", i)
		wantSender := map[int]string{7: advertKey, 8: advertKey, 13: otherKey}[i]
		assert.Equal(t, wantSender, p.Sender, "record %d: sender", i)
		assert.Equal(t, wantSender != "", p.Advert != nil, "record %d: advert", i)
	}
	assert.Equal(t, advert, got.Packets[7].Advert)
}

// A bridge that wasn't asked for messages has them left out, true or not.
func TestHeardMessageFromABridgeNotAsked(t *testing.T) {
	for name, cfg := range map[string]Config{
		"no channels configured": {Listen: []string{ListenHeard}},
		"host doesn't share":     {Listen: []string{ListenHeard}, HeardChannels: []string{"Public"}},
		"another channel asked":  {Listen: []string{ListenHeard}, HeardChannels: []string{"#fire"}},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t, cfg)
			l := &recListener{}
			h.relay.SetListener(l)
			offers := []string{ListenHeard}
			if name == "another channel asked" {
				offers = append(offers, "messages")
			}
			b, _ := h.welcomeFor("gw-a", pubkeyA, offers...)
			now := time.Now().UnixMilli()
			b.sendJSON(heardJSON(1, pubkeyA, now, messageRec(t, now, "Public", recently, "Ann", "hi")))
			b.expectAck(1)
			eventually(t, 2*time.Second, func() bool { _, n := l.counts(); return n == 1 }, "no heard")
			require.Len(t, l.heard[0].Packets, 1)
			assert.Nil(t, l.heard[0].Packets[0].Message)
			// It was a true message: not asked for, which is not the same as false.
			assert.Equal(t, 1, l.heard[0].Unasked)
			assert.Zero(t, l.heard[0].Unverified+l.heard[0].WrongClock)
			assert.EqualValues(t, 1, h.relay.Metrics().HeardUnasked)
		})
	}
}

// A true message whose timestamp can't be right is left out; the record
// stays. And what a reader can't see for what it is, the relay takes out
// itself: it reads the text from the proof, not from the bridge.
func TestHeardMessageTimesAndCleaning(t *testing.T) {
	h := newHarness(t, Config{Listen: []string{ListenHeard}, HeardChannels: []string{"#fire"}})
	l := &recListener{}
	h.relay.SetListener(l)
	b, _ := h.welcomeFor("gw-a", pubkeyA, ListenHeard, "messages")

	now := time.Now()
	at := func(d time.Duration) uint32 { return uint32(now.Add(d).Unix()) }
	y2020 := uint32(time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC).Unix())
	cases := []struct {
		what         string
		sender, text string
		ts           uint32
		kept         bool
		wantSender   string
		wantText     string
	}{
		{"a minute ago", "Ann", "hi", at(-time.Minute), true, "Ann", "hi"},
		{"a sender's clock some hours fast", "Ann", "hi", at(23 * time.Hour), true, "Ann", "hi"},
		{"the first second of 2020", "Ann", "hi", y2020, true, "Ann", "hi"},
		{"other scripts and emoji", "José 火", "café \U0001f525", at(0), true, "José 火", "café \U0001f525"},
		{"text reversed", "Ann", "pay ‮eno", at(0), true, "Ann", "pay eno"},
		{"zero-width space in the name", "An​n", "hi", at(0), true, "Ann", "hi"},
		{"line separator", "Ann", "one two\nthree", at(0), true, "Ann", "one two three"},
		{"more than a day ahead", "Ann", "hi", at(25 * time.Hour), false, "", ""},
		{"far ahead", "Ann", "hi", 0xFFFFFFFF, false, "", ""},
		{"the last second of 2019", "Ann", "hi", y2020 - 1, false, "", ""},
		{"a clock never set", "Ann", "hi", 0, false, "", ""},
		{"nothing visible", "Ann", "​‮", at(0), false, "", ""},
		{"not text", "Ann\xff", "hi", at(0), false, "", ""},
	}
	var packets []any
	for _, c := range cases {
		packets = append(packets, messageRec(t, now.UnixMilli(), "#fire", c.ts, c.sender, c.text))
	}
	b.sendJSON(heardJSON(1, pubkeyA, now.UnixMilli(), packets...))
	b.expectAck(1)
	eventually(t, 2*time.Second, func() bool { _, n := l.counts(); return n == 1 }, "no heard")
	got := l.heard[0]
	require.Len(t, got.Packets, len(cases), "every record is kept")
	assert.Zero(t, got.Lost)
	assert.Equal(t, 4, got.WrongClock, "true messages from a clock that can't be right")
	assert.Equal(t, 2, got.Unverified, "nothing to show, and not text")
	assert.Zero(t, got.Unasked)
	m := h.relay.Metrics()
	assert.EqualValues(t, 4, m.HeardWrongClock)
	assert.EqualValues(t, 2, m.HeardUnverified)
	for i, c := range cases {
		m := got.Packets[i].Message
		if assert.Equal(t, c.kept, m != nil, c.what) && m != nil {
			assert.Equal(t, c.wantSender, m.Sender, c.what)
			assert.Equal(t, c.wantText, m.Text, c.what)
			assert.Equal(t, int64(c.ts), m.SentAt.Unix(), c.what)
		}
	}
}

// Without HeardChannels the relay still takes an advert and its sender,
// which come with the records.
func TestAdvertSenderNeedsNoChannels(t *testing.T) {
	h := newHarness(t, Config{Listen: []string{ListenHeard}})
	l := &recListener{}
	h.relay.SetListener(l)
	b, _ := h.welcomeFor("gw-a", pubkeyA, ListenHeard)
	now := time.Now().UnixMilli()
	advert, hash, sender := testAdvert(7, "Test Repeater")
	b.sendJSON(heardJSON(1, pubkeyA, now, heardRec(now, 4, hash, map[string]any{"advert": advert, "sender": sender})))
	b.expectAck(1)
	eventually(t, 2*time.Second, func() bool { _, n := l.counts(); return n == 1 }, "no heard")
	require.Len(t, l.heard[0].Packets, 1)
	assert.Equal(t, sender, l.heard[0].Packets[0].Sender)
	assert.Equal(t, advert, l.heard[0].Packets[0].Advert)
	assert.Zero(t, l.heard[0].Unverified)
}
