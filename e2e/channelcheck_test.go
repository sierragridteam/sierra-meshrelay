package e2e

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sierragridteam/sierra-meshrelay/internal/bridge"
	"github.com/sierragridteam/sierra-meshrelay/meshops/meshsim"
	"github.com/sierragridteam/sierra-meshrelay/meshproto"
	"github.com/sierragridteam/sierra-meshrelay/relay"
)

type quietHolder struct{}

func (quietHolder) Deliver([]byte) {}
func (quietHolder) Notify(any)     {}
func (quietHolder) End(string)     {}

// TestChannelCheck: the relay has one gateway's node send a message on a
// hashtag channel and names the packet; another gateway's radio hears that
// packet, and the record its bridge reports carries the same hash.
func TestChannelCheck(t *testing.T) {
	lr := startRelay(t, func(c *relay.Config) { c.Listen = []string{relay.ListenHeard} })
	l := &listener{}
	lr.relay.SetListener(l)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	cabinMesh := meshsim.New()
	private := [meshproto.ChannelKeySize]byte{7, 7, 7}
	cabinMesh.PutChannel(1, "family", private) // the host's own
	cabin := startMeshNode(t, "Cabin Node", cabinMesh)
	startBridge(t, lr, "cabin", lr.createGateway("cabin"), cabin)
	lr.waitGateway("cabin", "cabin online", connected)

	ridge := startNode(t, "Ridge Node")
	rb, _ := startBridge(t, lr, "ridge", lr.createGateway("ridge"), ridge, func(o *bridge.Options) {
		o.HeardInterval = 20 * time.Millisecond
	})
	lr.waitGateway("ridge", "ridge listening", func(d gatewayDetail) bool { return connected(d) && rb.Status().SharesHeard })

	req := relay.ChannelCheckRequest{Gateway: "cabin", Client: "checks", Priority: relay.PriorityBackground,
		Channel: "#sierra-test", Text: "sierra check 7f3a9c21"}

	// Someone is using the gateway: nothing is sent, and no hash is given.
	held, err := lr.relay.Acquire(relay.LeaseRequest{Gateway: "cabin", Client: "a person", Role: relay.RoleAgent,
		Priority: relay.PriorityNormal, Holder: quietHolder{}})
	if err != nil {
		t.Fatal(err)
	}
	if c, err := lr.relay.SendChannelCheck(ctx, req); !errors.Is(err, relay.ErrBusy) || c.Hash != "" || len(cabinMesh.Sent()) != 0 {
		t.Fatalf("busy gateway: %+v %v, sent %d", c, err, len(cabinMesh.Sent()))
	}
	lr.relay.Release(held)

	before := time.Now().Add(-time.Second)
	c, err := lr.relay.SendChannelCheck(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if c.Pubkey != cabin.PubkeyHex() || !c.ChannelAdded || len(c.Hash) != 16 || c.SentAt.Before(before) || c.SentAt.Nanosecond() != 0 {
		t.Fatalf("check %+v", c)
	}
	if name, k := cabinMesh.ChannelAt(1); name != "family" || k != private {
		t.Fatal("the host's channel was touched")
	}
	if name, _ := cabinMesh.ChannelAt(2); name != "#sierra-test" {
		t.Fatalf("slot 2 holds %q", name)
	}
	sent := cabinMesh.Sent()
	if len(sent) != 1 {
		t.Fatalf("the node sent %d packets", len(sent))
	}

	// Ridge's radio hears it, one hop on.
	payload := sent[0][2:]
	rx := append([]byte{meshproto.PushLogRxData, 0x10, 0xB0, byte(meshproto.PayloadGroupText<<2) | meshproto.RouteFlood, 1, 0x7C}, payload...)
	if err := ridge.Push(rx); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		if n, _ := l.counts(); n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("ridge's record never arrived")
		}
		time.Sleep(10 * time.Millisecond)
	}
	l.mu.Lock()
	h := l.heard[0]
	l.mu.Unlock()
	if h.Hash != c.Hash || h.Channel != c.ChannelHash || h.Hops != 1 || h.Kind != meshproto.PayloadGroupText {
		t.Fatalf("heard %+v, the check was %+v", h, c)
	}

	// A second check finds the channel and adds nothing; its packet differs.
	req.Text = "sierra check 00000001"
	c2, err := lr.relay.SendChannelCheck(ctx, req)
	if err != nil || c2.ChannelAdded || c2.Hash == c.Hash || len(cabinMesh.Sent()) != 2 {
		t.Fatalf("second check %+v %v", c2, err)
	}

	// A node with no free slot is left as it is, and sends nothing.
	fullMesh := meshsim.New()
	fullMesh.SetChannelSlots(2)
	fullMesh.PutChannel(1, "family", private)
	full := startMeshNode(t, "Full Node", fullMesh)
	startBridge(t, lr, "full", lr.createGateway("full"), full)
	lr.waitGateway("full", "full online", connected)
	req.Gateway = "full"
	if c, err := lr.relay.SendChannelCheck(ctx, req); !errors.Is(err, relay.ErrNoFreeChannel) || c.Hash != "" || len(fullMesh.Sent()) != 0 {
		t.Fatalf("full node: %+v %v", c, err)
	}
	if name, k := fullMesh.ChannelAt(1); name != "family" || k != private {
		t.Fatal("the full node's channel was overwritten")
	}

	// A channel that isn't a hashtag channel is refused before any lease.
	req.Channel = "family"
	if _, err := lr.relay.SendChannelCheck(ctx, req); err == nil {
		t.Fatal("a private channel name was accepted")
	}
}
