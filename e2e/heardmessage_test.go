package e2e

import (
	"bytes"
	"crypto/ed25519"
	"encoding/hex"
	"slices"
	"testing"
	"time"

	"github.com/sierragridteam/sierra-meshrelay/internal/bridge"
	"github.com/sierragridteam/sierra-meshrelay/meshproto"
	"github.com/sierragridteam/sierra-meshrelay/relay"
)

func heardChannelText(t *testing.T, key [meshproto.ChannelKeySize]byte, sender, text string) []byte {
	t.Helper()
	p, err := meshproto.GroupTextPayload(key, 1765400000, sender, text)
	if err != nil {
		t.Fatal(err)
	}
	return append([]byte{meshproto.PushLogRxData, 0x10, 0xB0}, meshproto.FloodPacket(meshproto.PayloadGroupText, p)...)
}

func (l *listener) waitHeard(t *testing.T, n int) []relay.HeardRecord {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for {
		l.mu.Lock()
		got := slices.Clone(l.heard)
		l.mu.Unlock()
		if len(got) == n {
			return got
		}
		if time.Now().After(deadline) {
			t.Fatalf("heard %d records, want %d", len(got), n)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestLocalHeardMessages: through the real bridge and relay, the listener
// gets the sender name and text of a message on a public channel the relay
// asked for, and the sender of an advert. A message on a channel it didn't
// ask for, on a private channel, or sent directly comes as a record with
// nothing of what it says.
func TestLocalHeardMessages(t *testing.T) {
	lr := startRelay(t, func(c *relay.Config) {
		c.Listen = []string{relay.ListenHeard}
		c.HeardChannels = []string{relay.PublicChannelName, "#fire", "Family"}
	})
	l := &listener{}
	lr.relay.SetListener(l)
	tok := lr.createGateway("cabin")
	node := startNode(t, "Cabin Node")
	b, _ := startBridge(t, lr, "cabin", tok, node, func(o *bridge.Options) { o.HeardInterval = 20 * time.Millisecond })
	lr.waitGateway("cabin", "listening", func(d gatewayDetail) bool {
		return connected(d) && slices.Equal(b.Status().MessageChannels, []string{"Public", "#fire"})
	})
	if st := b.Status(); len(st.RefusedChannels) != 0 {
		t.Fatalf("the relay sent the bridge a name it shouldn't have: %q", st.RefusedChannels)
	}

	fire, _ := meshproto.HashtagChannelKey("#fire")
	sierras, _ := meshproto.HashtagChannelKey("#sierras")
	private := [meshproto.ChannelKeySize]byte{4, 4, 4, 4, 1, 1, 1, 1, 7, 7, 7, 7, 2, 2, 2, 2}
	advertKey := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{5}, ed25519.SeedSize))
	public := heardChannelText(t, meshproto.PublicChannelKey, "Ann", "road is open")
	direct := append([]byte{meshproto.PushLogRxData, 0x10, 0xB0}, meshproto.FloodPacket(meshproto.PayloadTextMessage, public[5:])...)
	advert := append([]byte{meshproto.PushLogRxData, 0x10, 0xB0},
		meshproto.FloodPacket(meshproto.PayloadAdvert, meshproto.AdvertPayload(advertKey, 1765400000, []byte{0x81, 'R'}))...)
	for _, f := range [][]byte{
		public,
		heardChannelText(t, fire, "Ridge 2", "smoke to the north"),
		heardChannelText(t, sierras, "Bob", "not asked for"),
		heardChannelText(t, private, "Cy", "family matter"),
		direct,
		advert,
	} {
		if err := node.Push(f); err != nil {
			t.Fatal(err)
		}
	}
	got := l.waitHeard(t, 6)
	sentAt := time.Unix(1765400000, 0).UTC()
	want := []*relay.HeardMessage{
		{Channel: "Public", Sender: "Ann", Text: "road is open", SentAt: sentAt},
		{Channel: "#fire", Sender: "Ridge 2", Text: "smoke to the north", SentAt: sentAt},
		nil, nil, nil, nil,
	}
	for i, p := range got {
		if m := p.Message; (m == nil) != (want[i] == nil) || m != nil && (m.Channel != want[i].Channel ||
			m.Sender != want[i].Sender || m.Text != want[i].Text || !m.SentAt.Equal(want[i].SentAt)) {
			t.Errorf("record %d: wrong message, or one where none may be", i)
		}
		if (p.Sender != "") != (i == 5) {
			t.Errorf("record %d: sender %q", i, p.Sender)
		}
	}
	// The listener can check both for itself, from the record alone.
	if m, ok := meshproto.VerifyHeardMessage("Public", got[0].Message.Plain, got[0].Hash); !ok || m.Text != "road is open" {
		t.Error("the message record doesn't prove itself")
	}
	if sender, ok := meshproto.VerifyHeardAdvert(got[5].Advert, got[5].Hash); !ok || hex.EncodeToString(sender[:]) != got[5].Sender {
		t.Error("the advert record doesn't prove itself")
	}
	if got[5].Sender != hex.EncodeToString(advertKey.Public().(ed25519.PublicKey)) {
		t.Errorf("advert sender %q", got[5].Sender)
	}
	if got[2].Kind != meshproto.PayloadGroupText || got[2].Channel == "" || got[4].Kind != meshproto.PayloadTextMessage {
		t.Errorf("the other records are kept as they were: %+v %+v", got[2].HeardPacket, got[4].HeardPacket)
	}
}

// TestLocalHeardMessagesHostDeclines: with share_messages off the records
// still come, with no message in them.
func TestLocalHeardMessagesHostDeclines(t *testing.T) {
	lr := startRelay(t, func(c *relay.Config) {
		c.Listen = []string{relay.ListenHeard}
		c.HeardChannels = []string{relay.PublicChannelName}
	})
	l := &listener{}
	lr.relay.SetListener(l)
	tok := lr.createGateway("cabin")
	node := startNode(t, "Cabin Node")
	b, _ := startBridge(t, lr, "cabin", tok, node, func(o *bridge.Options) {
		o.HeardInterval = 20 * time.Millisecond
		o.Config.Host.ShareMessages = false
	})
	lr.waitGateway("cabin", "listening", func(d gatewayDetail) bool { return connected(d) && b.Status().SharesHeard })
	if err := node.Push(heardChannelText(t, meshproto.PublicChannelKey, "Ann", "road is open")); err != nil {
		t.Fatal(err)
	}
	got := l.waitHeard(t, 1)
	if got[0].Message != nil || got[0].Kind != meshproto.PayloadGroupText {
		t.Fatal("a message from a host who declined")
	}
	if st := b.Status(); len(st.MessageChannels) != 0 || st.MessagesAllowed {
		t.Fatalf("status: %q %v", st.MessageChannels, st.MessagesAllowed)
	}
}
