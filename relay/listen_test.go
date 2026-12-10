package relay

import (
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
}

func (l *recListener) Push(p Push) { l.mu.Lock(); l.pushes = append(l.pushes, p); l.mu.Unlock() }
func (l *recListener) Heard(h Heard) {
	l.mu.Lock()
	l.heard = append(l.heard, h)
	l.mu.Unlock()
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
	b2.sendJSON(map[string]any{"type": "heard", "from": now - 1000, "to": now, "now": now})
	b.sendJSON(map[string]any{"type": "stats"}) // a round trip, so the above were read

	time.Sleep(150 * time.Millisecond)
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
	b.sendJSON(map[string]any{"type": "heard", "from": now - 1000, "to": now, "now": now, "lost": 3,
		"packets": []any{good, bad, outside}})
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
	assert.InDelta(t, got.To.UnixMilli()-500, p.At, 1)
	assert.EqualValues(t, 1, h.relay.Metrics().HeardPackets)
}

func TestHeardMessagesRefused(t *testing.T) {
	now := time.UnixMilli(1_765_400_000_000)
	ms := now.UnixMilli()
	ok := heardMsg{From: ms - 1000, To: ms, Now: ms}
	_, good := heardFrom(ok, now)
	require.True(t, good)
	for name, m := range map[string]heardMsg{
		"ends before it starts": {From: ms, To: ms - 1, Now: ms},
		"ends in the future":    {From: ms - 1000, To: ms + 1, Now: ms},
		"no send time":          {From: ms - 1000, To: ms},
		"clock a week out":      {From: ms - 1000 - 7*86400_000, To: ms - 7*86400_000, Now: ms - 7*86400_000},
		"a month long":          {From: ms - 30*86400_000, To: ms, Now: ms},
		"negative lost":         {From: ms - 1000, To: ms, Now: ms, Lost: -1},
		"too many records":      {From: ms - 1000, To: ms, Now: ms, Packets: make([]HeardPacket, meshproto.MaxHeardPackets+1)},
	} {
		if _, ok := heardFrom(m, now); ok {
			t.Errorf("%s: accepted", name)
		}
	}
	for name, p := range map[string]HeardPacket{
		"path without hops":  {Hash: "0123456789abcdef", Route: 1, Kind: 5, Path: "aa"},
		"path of wrong size": {Hash: "0123456789abcdef", Route: 1, Kind: 5, Hops: 2, HashSize: 2, Path: "aabb"},
		"hops without size":  {Hash: "0123456789abcdef", Route: 1, Kind: 5, Hops: 1, Path: "aa"},
		"short hash":         {Hash: "0123", Route: 1, Kind: 5},
		"route 4":            {Hash: "0123456789abcdef", Route: 4, Kind: 5},
		"long channel":       {Hash: "0123456789abcdef", Route: 1, Kind: 5, Channel: "a1b2"},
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
	b.sendJSON(map[string]any{"type": "heard", "from": now - 1000, "to": now, "now": now})
	time.Sleep(100 * time.Millisecond)
	_, n := l.counts()
	assert.Zero(t, n)
}
