package bridge_test

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/sierragridteam/sierra-meshrelay/internal/bridge"
	"github.com/sierragridteam/sierra-meshrelay/internal/relaytest"
	"github.com/sierragridteam/sierra-meshrelay/meshproto"
)

var listenBoth = []string{meshproto.ListenHeard, meshproto.ListenPushes}

// rxFrame is a received channel message whose payload carries the marker no
// test may see leave the bridge.
func rxFrame(hop byte) []byte {
	f := []byte{meshproto.PushLogRxData, 0xF0, 0xA0, 0x15, 0x01, hop, 0xA1, 0x11, 0x22}
	return append(f, "SECRET"...)
}

func fastHeard(o *bridge.Options) { o.HeardInterval, o.HeardQuiet = 10*time.Millisecond, time.Hour }

// expectHeard returns the next heard message, and fails if its JSON carries
// anything of a payload.
func expectHeard(t *testing.T, s *relaytest.Session) meshproto.HeardMsg {
	t.Helper()
	var raw json.RawMessage
	if err := s.Expect(meshproto.TypeHeard, &raw); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "SECRET") || strings.Contains(string(raw), "534543524554") {
		t.Fatalf("payload in a heard message: %s", raw)
	}
	var m meshproto.HeardMsg
	if err := json.Unmarshal(raw, &m); err != nil {
		t.Fatal(err)
	}
	return m
}

// ready waits until the bridge has a relay session and its node: before the
// welcome it keeps nothing of what the node hears.
func (h *harness) ready(s *relaytest.Session) {
	h.t.Helper()
	expectNode(h.t, s, meshproto.NodeConnected)
	h.waitFor("relay session", func(st bridge.Status) bool {
		return st.RelayConnected && st.Node.State == meshproto.NodeConnected
	})
}

func noHeard(t *testing.T, s *relaytest.Session, d time.Duration) {
	t.Helper()
	relaytest.Timeout, d = d, relaytest.Timeout
	defer func() { relaytest.Timeout = d }()
	if err := s.Expect(meshproto.TypeHeard, nil); err == nil {
		t.Fatal("a heard message was sent")
	}
}

func TestHelloOffersListening(t *testing.T) {
	h := start(t, setup{})
	want := []string{meshproto.ListenPushes, meshproto.ListenHeard, meshproto.ListenMessages}
	if got := h.session().Hello.Listen; !slices.Equal(got, want) {
		t.Fatalf("hello.listen = %v", got)
	}
}

// A relay that doesn't ask gets nothing, whatever the bridge offers.
func TestNothingPassedAlongUnasked(t *testing.T) {
	h := start(t, setup{tune: fastHeard})
	s := h.session()
	h.ready(s)
	_ = h.node.Push(rxFrame(0xAA))
	_ = h.node.Push([]byte{meshproto.PushBinaryResponse, 0, 1, 2, 3, 4, 9})
	if err := s.NoFrame(150 * time.Millisecond); err != nil {
		t.Fatal(err)
	}
	noHeard(t, s, 100*time.Millisecond)
	if st := h.bridge.Status(); st.SharesHeard || st.ForwardsPushes || st.HeardBuffered != 0 {
		t.Fatalf("status %+v", st)
	}
}

func TestIdlePushesForwardedWhenAsked(t *testing.T) {
	h := start(t, setup{listen: listenBoth, tune: fastHeard})
	s := h.session()
	h.ready(s)
	push := []byte{meshproto.PushBinaryResponse, 0, 1, 2, 3, 4, 9, 9}
	_ = h.node.Push([]byte("\x80SECRET")) // any other push is still dropped
	_ = h.node.Push(rxFrame(0xAA))        // and a received packet never goes as a frame
	_ = h.node.Push(push)
	if got := expectFrame(t, s); string(got) != string(push) {
		t.Fatalf("got % x", got)
	}
	if err := s.NoFrame(100 * time.Millisecond); err != nil {
		t.Fatal(err)
	}
	h.waitFor("counted", func(st bridge.Status) bool { return st.IdlePushes == 1 && st.ForwardsPushes })
}

func TestHeardRecordsSentAttachedOrNot(t *testing.T) {
	h := start(t, setup{listen: listenBoth, tune: fastHeard})
	s := h.session()
	h.ready(s)
	before := time.Now().UnixMilli()
	_ = h.node.Push(rxFrame(0xAA))
	m := expectHeard(t, s)
	if len(m.Packets) != 1 || m.Lost != 0 {
		t.Fatalf("%+v", m)
	}
	p := m.Packets[0]
	if p.Kind != meshproto.PayloadGroupText || p.Hops != 1 || p.Path != "aa" || p.Channel != "a1" ||
		p.SNR != -4 || p.RSSI != -96 || len(p.Hash) != 16 {
		t.Fatalf("%+v", p)
	}
	if m.From > p.At || p.At > m.To || m.To > m.Now || p.At < before-5 {
		t.Fatalf("times: %+v", m)
	}
	if m.Node != h.node.PubkeyHex() || m.Seq == 0 || m.Boot == "" {
		t.Fatalf("message doesn't say who heard or which it is: %+v", m)
	}

	// With a client attached the frame goes to it as before, and is still recorded.
	h.attach(s)
	_ = h.node.Push(rxFrame(0xBB))
	if got := expectFrame(t, s); got[0] != meshproto.PushLogRxData {
		t.Fatalf("got % x", got)
	}
	m2 := expectHeard(t, s)
	if len(m2.Packets) != 1 || m2.Packets[0].Path != "bb" || m2.From != m.To {
		t.Fatalf("second %+v after %+v", m2, m)
	}
	if m2.Packets[0].Hash != p.Hash {
		t.Fatal("the same payload by another path has the same hash")
	}
	h.waitFor("sent", func(st bridge.Status) bool { return st.HeardSent == 2 && st.HeardBuffered == 0 && st.SharesHeard })
}

func TestHostCanKeepHeardPacketsToThemselves(t *testing.T) {
	h := start(t, setup{listen: listenBoth, tune: func(o *bridge.Options) {
		fastHeard(o)
		o.Config.Host.ShareHeard = false
	}})
	s := h.session()
	if l := s.Hello.Listen; len(l) != 1 || l[0] != meshproto.ListenPushes {
		t.Fatalf("hello.listen = %v", l)
	}
	h.ready(s)
	_ = h.node.Push(rxFrame(0xAA))
	noHeard(t, s, 150*time.Millisecond)
	if st := h.bridge.Status(); st.SharesHeard || st.HeardBuffered != 0 {
		t.Fatalf("status %+v", st)
	}
}

// Quiet listening is reported, so it isn't taken for not listening.
func TestHeardNothingIsReported(t *testing.T) {
	h := start(t, setup{listen: listenBoth, tune: func(o *bridge.Options) {
		o.HeardInterval, o.HeardQuiet = 10*time.Millisecond, 60*time.Millisecond
	}})
	s := h.session()
	h.ready(s)
	a := expectHeard(t, s)
	b := expectHeard(t, s)
	if len(a.Packets) != 0 || a.To-a.From < 60 || b.From != a.To || b.To <= b.From {
		t.Fatalf("%+v then %+v", a, b)
	}
}

// A node link that drops ends the stretch: the time it was away is covered
// by no message.
func TestNodeDropEndsTheStretch(t *testing.T) {
	h := start(t, setup{listen: listenBoth, tune: fastHeard})
	s := h.session()
	h.ready(s)
	_ = h.node.Push(rxFrame(0xAA))
	first := expectHeard(t, s)
	time.Sleep(5 * time.Millisecond) // so the stretch runs on past that message
	before := h.node.Accepted()
	h.node.DropConn()
	end := expectHeard(t, s) // the stretch's end, with nothing in it
	if len(end.Packets) != 0 || end.From != first.To || end.To <= end.From {
		t.Fatalf("end %+v after %+v", end, first)
	}
	h.waitFor("node back", func(st bridge.Status) bool {
		return h.node.Accepted() > before && st.Node.State == meshproto.NodeConnected
	})
	_ = h.node.Push(rxFrame(0xBB))
	next := expectHeard(t, s)
	if len(next.Packets) != 1 || next.From < end.To {
		t.Fatalf("next %+v after %+v", next, end)
	}
}

// What is heard while the relay is away waits for it.
func TestHeardWaitsForTheRelay(t *testing.T) {
	h := start(t, setup{listen: listenBoth, tune: fastHeard})
	s := h.session()
	h.ready(s)
	_ = h.node.Push(rxFrame(0x01))
	first := expectHeard(t, s)
	_ = s.Close(meshproto.CloseGoingAway, "restarting")
	h.waitFor("relay gone", func(st bridge.Status) bool { return !st.RelayConnected })
	for i := range 30 {
		_ = h.node.Push(rxFrame(byte(i)))
	}
	h.waitFor("buffered", func(st bridge.Status) bool { return st.HeardBuffered == 30 })
	s2 := h.session()
	var got []meshproto.HeardPacket
	last := first.To
	for len(got) < 30 {
		m := expectHeard(t, s2)
		if m.From != last {
			t.Fatalf("a gap or overlap: from %d after %d", m.From, last)
		}
		if len(m.Packets) > meshproto.MaxHeardPackets {
			t.Fatalf("%d records in one message", len(m.Packets))
		}
		last = m.To
		got = append(got, m.Packets...)
	}
	for i, p := range got {
		if p.Path != string("0123456789abcdef"[i>>4])+string("0123456789abcdef"[i&15]) {
			t.Fatalf("record %d out of order: %+v", i, p)
		}
	}
}

// A relay that takes a message and doesn't acknowledge it gets it again,
// unchanged, on the same session and on the next: a write that succeeded
// isn't delivery.
func TestUnacknowledgedHeardIsSentAgain(t *testing.T) {
	h := start(t, setup{listen: listenBoth, tune: func(o *bridge.Options) {
		fastHeard(o)
		o.HeardAckTimeout = 50 * time.Millisecond
	}})
	h.relay.NoHeardAck.Store(true)
	s := h.session()
	h.ready(s)
	_ = h.node.Push(rxFrame(0x01))
	first := expectHeard(t, s)
	_ = h.node.Push(rxFrame(0x02))
	same := func(again meshproto.HeardMsg) {
		t.Helper()
		if again.Seq != first.Seq || again.Boot != first.Boot || again.From != first.From || again.To != first.To ||
			len(again.Packets) != 1 || !reflect.DeepEqual(again.Packets[0], first.Packets[0]) || again.Now < first.Now {
			t.Fatalf("first %+v\nagain %+v", first, again)
		}
	}
	same(expectHeard(t, s)) // the session isn't given up for it: a lease on it lives on
	if st := h.bridge.Status(); st.HeardSent != 0 || !st.RelayConnected {
		t.Fatalf("status %+v", st)
	}
	_ = s.Close(meshproto.CloseGoingAway, "restarting")
	s2 := h.session()
	same(expectHeard(t, s2))
	h.relay.NoHeardAck.Store(false)
	for {
		m := expectHeard(t, s2)
		if m.Seq == first.Seq {
			continue // sent again until the first acknowledgement
		}
		if m.Seq != first.Seq+1 || m.From != first.To || len(m.Packets) != 1 || m.Packets[0].Path != "02" {
			t.Fatalf("next %+v", m)
		}
		break
	}
	h.waitFor("both acknowledged", func(st bridge.Status) bool { return st.HeardSent == 2 && st.HeardBuffered == 0 })
}

// A relay that stops asking gets nothing more, and what waited is forgotten.
func TestRelayStopsAsking(t *testing.T) {
	h := start(t, setup{listen: listenBoth, tune: fastHeard})
	h.relay.NoHeardAck.Store(true) // so the record is still the bridge's when the relay goes
	s := h.session()
	h.ready(s)
	_ = h.node.Push(rxFrame(0xAA))
	expectHeard(t, s)
	if st := h.bridge.Status(); st.HeardBuffered != 1 {
		t.Fatalf("status %+v", st)
	}
	h.relay.Listen = nil
	_ = s.Close(meshproto.CloseGoingAway, "restarting")
	s2 := h.session()
	h.waitFor("forgotten", func(st bridge.Status) bool { return !st.SharesHeard && st.HeardBuffered == 0 })
	_ = h.node.Push(rxFrame(0xBB))
	noHeard(t, s2, 150*time.Millisecond)
}

// Public channel messages, and what must never be one.

var privateKey = [meshproto.ChannelKeySize]byte{9, 8, 7, 6, 5, 4, 3, 2, 1, 9, 8, 7, 6, 5, 4, 3}

// heardText is the frame a node reports a channel text message in.
func heardText(t *testing.T, key [meshproto.ChannelKeySize]byte, sender, text string) []byte {
	t.Helper()
	p, err := meshproto.GroupTextPayload(key, 1765400000, sender, text)
	if err != nil {
		t.Fatal(err)
	}
	return heardFrame(meshproto.PayloadGroupText, p)
}

func heardFrame(kind int, payload []byte) []byte {
	return append([]byte{meshproto.PushLogRxData, 0x10, 0xB0}, meshproto.FloodPacket(kind, payload)...)
}

func hashtagKey(t *testing.T, name string) [meshproto.ChannelKeySize]byte {
	t.Helper()
	key, err := meshproto.HashtagChannelKey(name)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// expectRecords reads heard messages until they hold n records. Each is
// checked for the marker by expectHeard.
func expectRecords(t *testing.T, s *relaytest.Session, n int) []meshproto.HeardPacket {
	t.Helper()
	var all []meshproto.HeardPacket
	for len(all) < n {
		all = append(all, expectHeard(t, s).Packets...)
	}
	if len(all) != n {
		t.Fatalf("%d records, want %d", len(all), n)
	}
	return all
}

// sameMessage says whether a record's message is the one wanted, and comes
// with the proof of it.
func sameMessage(p meshproto.HeardPacket, want *meshproto.HeardMessage) bool {
	m := p.Message
	verified, ok := meshproto.VerifyHeardMessage(m.Channel, m.Plain, p.Hash)
	return ok && reflect.DeepEqual(*m, verified) && m.Channel == want.Channel && m.Sender == want.Sender &&
		m.Text == want.Text && m.SentAt.Equal(want.SentAt)
}

func TestPublicChannelMessagesReported(t *testing.T) {
	asked := []string{"Public", "#fire", "Family", "8b3387e9c5cdea6ac9e5edbaa115cd72"}
	for i := range meshproto.MaxHeardChannels { // 14 more are taken, 2 are past the limit
		asked = append(asked, fmt.Sprintf("#extra%d", i))
	}
	h := start(t, setup{listen: listenBoth, channels: asked, tune: fastHeard})
	s := h.session()
	h.ready(s)
	advertKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{3}, ed25519.SeedSize))
	public := heardText(t, meshproto.PublicChannelKey, "Ann", "road is open")
	for _, f := range [][]byte{
		public,
		heardText(t, hashtagKey(t, "#fire"), "Ridge 2", "smoke to the north"),
		heardText(t, hashtagKey(t, "#sierras"), "Bob", "SECRET not asked for"),
		heardText(t, privateKey, "Cy", "SECRET family matter"),
		heardFrame(meshproto.PayloadTextMessage, public[3:]), // a direct message, whatever is in it
		heardFrame(meshproto.PayloadTextMessage, append([]byte{0xA1, 0xB2, 0x11, 0x22}, "SECRET direct"...)),
		heardFrame(meshproto.PayloadAdvert, meshproto.AdvertPayload(advertKey, 1765400000, append([]byte{0x81}, "Test Repeater"...))),
	} {
		_ = h.node.Push(f)
	}
	got := expectRecords(t, s, 7)
	want := []*meshproto.HeardMessage{
		{Channel: "Public", Sender: "Ann", Text: "road is open", SentAt: time.Unix(1765400000, 0).UTC()},
		{Channel: "#fire", Sender: "Ridge 2", Text: "smoke to the north", SentAt: time.Unix(1765400000, 0).UTC()},
		nil, nil, nil, nil, nil,
	}
	for i, p := range got {
		switch {
		case (p.Message == nil) != (want[i] == nil), p.Message != nil && !sameMessage(p, want[i]):
			t.Errorf("record %d: wrong message, or one where none may be", i)
		case (p.Sender != "") != (i == 6):
			t.Errorf("record %d: sender %q", i, p.Sender)
		}
	}
	if sender, ok := meshproto.VerifyHeardAdvert(got[6].Advert, got[6].Hash); !ok || hex.EncodeToString(sender[:]) != got[6].Sender {
		t.Error("the advert record doesn't prove its sender")
	}
	if got[6].Sender != hex.EncodeToString(advertKey.Public().(ed25519.PublicKey)) || got[6].Kind != meshproto.PayloadAdvert {
		t.Errorf("advert record %+v", got[6])
	}
	st := h.bridge.Status()
	if len(st.MessageChannels) != meshproto.MaxHeardChannels || !slices.Equal(st.MessageChannels[:2], []string{"Public", "#fire"}) ||
		!slices.Equal(st.RefusedChannels, asked[2:4]) || st.RefusedMore != 0 || st.ChannelsPastLimit != 2 || !st.MessagesAllowed {
		t.Fatalf("status: channels %q, refused %q, past the limit %d, allowed %v", st.MessageChannels, st.RefusedChannels, st.ChannelsPastLimit, st.MessagesAllowed)
	}
	// The bridge logs which channels, never what was said on them.
	if logs := h.logs.String(); strings.Contains(logs, "road is open") || strings.Contains(logs, "Ann") || strings.Contains(logs, "smoke") {
		t.Fatal("a message in the bridge's log")
	}
}

func TestHostCanKeepMessagesToThemselves(t *testing.T) {
	h := start(t, setup{listen: listenBoth, channels: []string{"Public", "#fire"}, tune: func(o *bridge.Options) {
		fastHeard(o)
		o.Config.Host.ShareMessages = false
	}})
	s := h.session()
	if l := s.Hello.Listen; !slices.Equal(l, []string{meshproto.ListenPushes, meshproto.ListenHeard}) {
		t.Fatalf("hello.listen = %v", l)
	}
	h.ready(s)
	advertKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{4}, ed25519.SeedSize))
	_ = h.node.Push(heardText(t, meshproto.PublicChannelKey, "Ann", "SECRET though public"))
	_ = h.node.Push(heardFrame(meshproto.PayloadAdvert, meshproto.AdvertPayload(advertKey, 1765400000, nil)))
	got := expectRecords(t, s, 2)
	if got[0].Message != nil || got[0].Kind != meshproto.PayloadGroupText || got[0].Channel == "" {
		t.Fatal("the record is kept, without its message")
	}
	if got[1].Sender != hex.EncodeToString(advertKey.Public().(ed25519.PublicKey)) {
		t.Fatal("an advert's sender is part of the record")
	}
	if st := h.bridge.Status(); len(st.MessageChannels) != 0 || len(st.RefusedChannels) != 0 || st.MessagesAllowed || !st.SharesHeard {
		t.Fatalf("status: channels %q, refused %q, allowed %v", st.MessageChannels, st.RefusedChannels, st.MessagesAllowed)
	}
}

// A relay that names no channel (an older one) gets records as they were.
func TestNoMessagesUnlessChannelsAreNamed(t *testing.T) {
	h := start(t, setup{listen: listenBoth, tune: fastHeard})
	s := h.session()
	h.ready(s)
	_ = h.node.Push(heardText(t, meshproto.PublicChannelKey, "Ann", "SECRET though public"))
	if got := expectRecords(t, s, 1); got[0].Message != nil {
		t.Fatal("a message nobody asked for")
	}
	if st := h.bridge.Status(); len(st.MessageChannels) != 0 || !st.MessagesAllowed {
		t.Fatalf("status %+v", st)
	}
}

// With share_heard off there are no records, so no messages either,
// whatever share_messages says.
func TestNoMessagesWithoutHeard(t *testing.T) {
	h := start(t, setup{listen: listenBoth, channels: []string{"Public"}, tune: func(o *bridge.Options) {
		fastHeard(o)
		o.Config.Host.ShareHeard = false
	}})
	s := h.session()
	if slices.Contains(s.Hello.Listen, meshproto.ListenMessages) {
		t.Fatalf("hello.listen = %v", s.Hello.Listen)
	}
	h.ready(s)
	_ = h.node.Push(heardText(t, meshproto.PublicChannelKey, "Ann", "SECRET though public"))
	noHeard(t, s, 150*time.Millisecond)
	if st := h.bridge.Status(); len(st.MessageChannels) != 0 || st.MessagesAllowed {
		t.Fatalf("status %+v", st)
	}
}
