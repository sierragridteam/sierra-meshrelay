package meshops_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sierragridteam/sierra-meshrelay/meshops"
	"github.com/sierragridteam/sierra-meshrelay/meshops/meshsim"
	"github.com/sierragridteam/sierra-meshrelay/meshproto"
)

func TestChannels(t *testing.T) {
	ctx := context.Background()
	n := meshsim.New()
	s := session(n)
	cs, err := s.Channels(ctx)
	if err != nil || len(cs) != 8 || cs[0].Name != "Public" || cs[0].Key != meshproto.PublicChannelKey || cs[0].Empty() || !cs[1].Empty() {
		t.Fatalf("channels: %+v %v", cs, err)
	}
	var re *meshops.RefusedError
	if _, err := s.Channel(ctx, 8); !errors.As(err, &re) || re.Code != meshops.ErrCodeNotFound {
		t.Fatalf("past the last slot: %v", err)
	}
}

func TestEnsureChannelNeverWritesASlotInUse(t *testing.T) {
	ctx := context.Background()
	key, _ := meshproto.HashtagChannelKey("#sierra-test")
	private := [meshproto.ChannelKeySize]byte{1, 2, 3}

	// The host's channels are left alone; the first empty slot is taken.
	n := meshsim.New()
	n.PutChannel(1, "family", private)
	// A slot with a name and no key, or a key and no name, is in use too.
	n.PutChannel(2, "named only", [meshproto.ChannelKeySize]byte{})
	n.PutChannel(3, "", [meshproto.ChannelKeySize]byte{9})
	s := session(n)
	idx, added, err := s.EnsureChannel(ctx, "#sierra-test", key)
	if err != nil || idx != 4 || !added {
		t.Fatalf("ensure: %d %v %v", idx, added, err)
	}
	if name, k := n.ChannelAt(1); name != "family" || k != private {
		t.Fatalf("the host's channel changed: %q", name)
	}
	if name, k := n.ChannelAt(4); name != "#sierra-test" || k != key {
		t.Fatalf("slot 4: %q", name)
	}
	// Already there: found, nothing written, whatever the host called it.
	n.PutChannel(4, "renamed by the host", key)
	if idx, added, err = s.EnsureChannel(ctx, "#sierra-test", key); err != nil || idx != 4 || added {
		t.Fatalf("second ensure: %d %v %v", idx, added, err)
	}
	if name, _ := n.ChannelAt(4); name != "renamed by the host" {
		t.Fatalf("slot 4 rewritten: %q", name)
	}

	// A channel of the same name with another key is the host's: not ours, not touched.
	n2 := meshsim.New()
	n2.SetChannelSlots(2)
	n2.PutChannel(1, "#sierra-test", private)
	if _, _, err := session(n2).EnsureChannel(ctx, "#sierra-test", key); !errors.Is(err, meshops.ErrNoFreeChannel) {
		t.Fatalf("full node: %v", err)
	}
	if name, k := n2.ChannelAt(1); name != "#sierra-test" || k != private {
		t.Fatal("the host's same-named channel was overwritten")
	}
	// A board with the Public slot only.
	n3 := meshsim.New()
	n3.SetChannelSlots(1)
	if _, _, err := session(n3).EnsureChannel(ctx, "#sierra-test", key); !errors.Is(err, meshops.ErrNoFreeChannel) {
		t.Fatalf("one-slot node: %v", err)
	}
	if name, _ := n3.ChannelAt(0); name != "Public" {
		t.Fatal("Public was overwritten")
	}
}

func TestSendChannelTextSendsThePacketTheHashNames(t *testing.T) {
	ctx := context.Background()
	key, _ := meshproto.HashtagChannelKey("#sierra-test")
	n := meshsim.New()
	n.SetName("Cabin Node")
	s := session(n)
	idx, _, err := s.EnsureChannel(ctx, "#sierra-test", key)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Unix(1765400000, 0)
	if err := s.SendChannelText(ctx, idx, at, "sierra check 7f3a9c21"); err != nil {
		t.Fatal(err)
	}
	sent := n.Sent()
	if len(sent) != 1 {
		t.Fatalf("sent %d packets", len(sent))
	}
	heard, ok := meshproto.ParseHeard(append([]byte{meshproto.PushLogRxData, 0x10, 0xB0}, sent[0]...))
	if !ok || heard.Hash != "d8a02454762c254b" {
		t.Fatalf("the packet a receiver reports: %+v %v", heard, ok)
	}
	want, _ := meshproto.GroupTextHash(key, uint32(at.Unix()), "Cabin Node", "sierra check 7f3a9c21")
	if heard.Hash != want {
		t.Fatalf("hash %s, worked out as %s", heard.Hash, want)
	}
	var re *meshops.RefusedError
	if err := s.SendChannelText(ctx, 9, at, "x"); !errors.As(err, &re) {
		t.Fatalf("a slot the node doesn't have: %v", err)
	}
	if len(n.Sent()) != 1 {
		t.Fatal("something was sent on a slot the node doesn't have")
	}
}
