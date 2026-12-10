package e2e

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"strings"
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

// The packet for "#sierra-test", 1765400000, "Cabin Node", "sierra check
// 7f3a9c21", worked out with openssl (AES-128-ECB, HMAC-SHA256) and
// sha256sum from the firmware's layout, not with meshproto: the tests below
// compare what the relay says and what the node is told against these.
const (
	vectorPayload = "a7505b18780d712bef6466e1decc3afea5694230bcbc53789f97d3751d8c6c4cce920052cd71795166e1c4802c083d13832d46"
	vectorHash    = "d8a02454762c254b"
	vectorText    = "sierra check 7f3a9c21"
)

func vectorClock() time.Time { return time.Unix(1765400000, 700e6) }

// TestChannelCheck: the relay has one gateway's node send a message on a
// hashtag channel and names the packet; another gateway's radio hears that
// packet, and the record its bridge reports carries the same hash. The
// channel is on the sending node only for the send.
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

	// The message is stamped after the channel work and just before the
	// send command: when the clock is read the channel is already on the
	// node and nothing has been sent.
	var willAdd []int
	var atStamp [][2]int
	req := relay.ChannelCheckRequest{Gateway: "cabin", Client: "checks", Priority: relay.PriorityBackground,
		Channel: "#sierra-test", Text: vectorText,
		Now: func() time.Time {
			atStamp = append(atStamp, [2]int{len(cabinMesh.ChannelCommands()), len(cabinMesh.Sent())})
			return vectorClock()
		},
		WillAdd: func(slot int) error { willAdd = append(willAdd, slot); return nil }}

	// Someone is using the gateway: nothing is sent, and no hash is given.
	held, err := lr.relay.Acquire(relay.LeaseRequest{Gateway: "cabin", Client: "a person", Role: relay.RoleAgent,
		Priority: relay.PriorityNormal, Holder: quietHolder{}})
	if err != nil {
		t.Fatal(err)
	}
	if c, err := lr.relay.SendChannelCheck(ctx, req); !errors.Is(err, relay.ErrBusy) || c.Hash != "" || c.MaybeSent || c.ChannelLeft ||
		len(cabinMesh.Sent()) != 0 || len(cabinMesh.ChannelCommands()) != 0 {
		t.Fatalf("busy gateway: %+v %v, sent %d", c, err, len(cabinMesh.Sent()))
	}
	lr.relay.Release(held)

	c, err := lr.relay.SendChannelCheck(ctx, req)
	if err != nil {
		t.Fatal(err)
	}
	if c.Pubkey != cabin.PubkeyHex() || !c.ChannelAdded || c.ChannelLeft || !c.SlotKnown || c.Slot != 2 || c.MaybeSent ||
		!c.SentAt.Equal(time.Unix(1765400000, 0)) || len(willAdd) != 1 || willAdd[0] != 2 {
		t.Fatalf("check %+v, willAdd %v", c, willAdd)
	}
	if c.Hash != vectorHash {
		t.Fatalf("the relay names the packet %s, the vector is %s", c.Hash, vectorHash)
	}
	if len(atStamp) != 1 || atStamp[0] != [2]int{1, 0} {
		t.Fatalf("the clock was read at %v (channel commands, packets sent), want once, after the channel was written and before the send", atStamp)
	}
	if name, k := cabinMesh.ChannelAt(1); name != "family" || k != private {
		t.Fatal("the host's channel was touched")
	}
	// The channel is gone again: the slot is as it was.
	if name, k := cabinMesh.ChannelAt(2); name != "" || k != [meshproto.ChannelKeySize]byte{} {
		t.Fatalf("slot 2 still holds %q after the check", name)
	}
	// What the node was told, byte for byte: the channel into slot 2, the
	// message on slot 2 with the vector's timestamp, slot 2 emptied.
	cmds := cabinMesh.ChannelCommands()
	if len(cmds) != 3 || cmds[0][0] != 32 || cmds[0][1] != 2 || cmds[2][0] != 32 || cmds[2][1] != 2 ||
		!bytes.Equal(cmds[2][2:], make([]byte, 32+meshproto.ChannelKeySize)) {
		t.Fatalf("the node was sent %x", cmds)
	}
	if want := "0300" + "02" + "c0dd3969" + hex.EncodeToString([]byte(vectorText)); hex.EncodeToString(cmds[1]) != want {
		t.Fatalf("the send command was %x, want %s", cmds[1], want)
	}
	sent := cabinMesh.Sent()
	if len(sent) != 1 {
		t.Fatalf("the node sent %d packets", len(sent))
	}
	if got := hex.EncodeToString(sent[0]); got != "1500"+vectorPayload {
		t.Fatalf("the node transmitted %s", got)
	}

	// Ridge's radio hears it, one hop on. The frame is made from the vector,
	// not from what the simulator built.
	payload, _ := hex.DecodeString(vectorPayload)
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

	// A second check, told where the channel went last time, reads that one
	// slot, adds, sends and removes again; its packet differs.
	req.Text = "sierra check 00000001"
	req.SlotHint = &c.Slot
	c2, err := lr.relay.SendChannelCheck(ctx, req)
	if err != nil || !c2.ChannelAdded || c2.ChannelLeft || c2.Slot != 2 || c2.Hash == c.Hash || len(cabinMesh.Sent()) != 2 {
		t.Fatalf("second check %+v %v", c2, err)
	}
	if name, _ := cabinMesh.ChannelAt(2); name != "" {
		t.Fatalf("slot 2 holds %q after the second check", name)
	}

	// A node with no free slot is left as it is, and sends nothing.
	fullMesh := meshsim.New()
	fullMesh.SetChannelSlots(2)
	fullMesh.PutChannel(1, "family", private)
	full := startMeshNode(t, "Full Node", fullMesh)
	startBridge(t, lr, "full", lr.createGateway("full"), full)
	lr.waitGateway("full", "full online", connected)
	req.Gateway, req.SlotHint = "full", nil
	if c, err := lr.relay.SendChannelCheck(ctx, req); !errors.Is(err, relay.ErrNoFreeChannel) || c.Hash != "" || c.MaybeSent || c.ChannelLeft ||
		len(fullMesh.Sent()) != 0 || len(fullMesh.ChannelCommands()) != 0 {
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

// checkNode starts a relay with one gateway, "cabin", on a simulated node.
func checkNode(t *testing.T, name string) (*localRelay, *meshsim.Node, relay.ChannelCheckRequest) {
	t.Helper()
	lr := startRelay(t)
	mesh := meshsim.New()
	startBridge(t, lr, "cabin", lr.createGateway("cabin"), startMeshNode(t, name, mesh))
	lr.waitGateway("cabin", "cabin online", connected)
	return lr, mesh, relay.ChannelCheckRequest{Gateway: "cabin", Client: "checks", Priority: relay.PriorityBackground,
		Channel: "#sierra-test", Text: vectorText, Now: vectorClock}
}

// A host that already has the channel sends on it, and its node is not
// written at all.
func TestChannelCheckOnAHostsOwnChannel(t *testing.T) {
	lr, mesh, req := checkNode(t, "Cabin Node")
	key, _ := meshproto.HashtagChannelKey("#sierra-test")
	mesh.PutChannel(3, "tests (mine)", key)
	req.WillAdd = func(int) error { t.Error("WillAdd called for a channel the host has"); return nil }
	c, err := lr.relay.SendChannelCheck(context.Background(), req)
	if err != nil || c.ChannelAdded || c.ChannelLeft || c.Slot != 3 || c.Hash != vectorHash {
		t.Fatalf("check %+v %v", c, err)
	}
	if name, k := mesh.ChannelAt(3); name != "tests (mine)" || k != key {
		t.Fatalf("the host's channel changed: %q", name)
	}
	for _, cmd := range mesh.ChannelCommands() {
		if cmd[0] == 32 {
			t.Fatalf("the node's channels were written: %x", cmd)
		}
	}
	// A removal asked for by mistake on another slot writes nothing either.
	mesh.PutChannel(4, "family", [meshproto.ChannelKeySize]byte{7})
	rm, err := lr.relay.RemoveChannel(context.Background(), relay.ChannelRemoveRequest{Gateway: "cabin", Client: "checks", Channel: "#sierra-test", Slot: 4})
	if err != nil || rm.Removed {
		t.Fatalf("removal on a slot with another channel: %+v %v", rm, err)
	}
	if name, _ := mesh.ChannelAt(4); name != "family" {
		t.Fatal("another channel was removed")
	}
}

// The node's name as SELF_INFO gives it was cut by the firmware in the
// middle of a character. The hash the relay gives is the one of the packet
// with the name's raw bytes (worked out with openssl, not meshproto).
func TestChannelCheckWithANameCutMidCharacter(t *testing.T) {
	lr, mesh, req := checkNode(t, "Granite Ridge Gateway Node 01 \xf0\x9f\x8f\x94"[:31])
	c, err := lr.relay.SendChannelCheck(context.Background(), req)
	if err != nil || c.Hash != "f21485bec8332c39" {
		t.Fatalf("check %+v %v", c, err)
	}
	heard, ok := meshproto.ParseHeard(append([]byte{meshproto.PushLogRxData, 0x10, 0xB0}, mesh.Sent()[0]...))
	if !ok || heard.Hash != c.Hash {
		t.Fatalf("receivers report %s, the relay said %s", heard.Hash, c.Hash)
	}
}

// The slot can't be emptied after the send: the check still counts (it was
// sent), the caller is told the channel is left, and RemoveChannel takes it
// off later.
func TestChannelCheckLeftOnTheNodeIsRemovedLater(t *testing.T) {
	lr, mesh, req := checkNode(t, "Cabin Node")
	// The clock is read after the channel is written and before the send:
	// from here the node ignores the next write to its channels.
	req.Now = func() time.Time { mesh.Lose(32, 1); return vectorClock() }
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	c, err := lr.relay.SendChannelCheck(ctx, req)
	if err != nil || c.Hash != vectorHash || !c.ChannelAdded || !c.ChannelLeft || c.Slot != 1 {
		t.Fatalf("check %+v %v", c, err)
	}
	if name, _ := mesh.ChannelAt(1); name != "#sierra-test" {
		t.Fatalf("slot 1 holds %q", name)
	}
	// The node refuses to read the slot for a reason other than "no such
	// slot": that says nothing of the channel, and the removal stays owed.
	mesh.Refuse(31, 4)
	if rm, err := lr.relay.RemoveChannel(context.Background(), relay.ChannelRemoveRequest{Gateway: "cabin", Client: "checks",
		Channel: "#sierra-test", Slot: c.Slot, Pubkey: c.Pubkey, Confirmed: true}); err == nil || rm.Removed {
		t.Fatalf("a refused read settled the removal: %+v %v", rm, err)
	}
	// Asked for another node (the gateway's radio was swapped since): nothing is touched.
	if rm, err := lr.relay.RemoveChannel(context.Background(), relay.ChannelRemoveRequest{Gateway: "cabin", Client: "checks",
		Channel: "#sierra-test", Slot: c.Slot, Pubkey: strings.Repeat("ab", 32)}); !errors.Is(err, relay.ErrWrongNode) || rm.Removed {
		t.Fatalf("removal on another node: %+v %v", rm, err)
	}
	if name, _ := mesh.ChannelAt(1); name != "#sierra-test" {
		t.Fatal("a removal meant for another node was carried out")
	}
	rm, err := lr.relay.RemoveChannel(context.Background(), relay.ChannelRemoveRequest{Gateway: "cabin", Client: "checks",
		Priority: relay.PriorityBackground, Channel: "#sierra-test", Slot: c.Slot, Pubkey: c.Pubkey, Confirmed: c.ChannelAdded})
	if err != nil || !rm.Removed {
		t.Fatalf("removal: %+v %v", rm, err)
	}
	if name, k := mesh.ChannelAt(1); name != "" || k != [meshproto.ChannelKeySize]byte{} {
		t.Fatalf("slot 1 after the removal: %q", name)
	}
	// Asked again: nothing there, nothing written, no error.
	n := len(mesh.ChannelCommands())
	if rm, err = lr.relay.RemoveChannel(context.Background(), relay.ChannelRemoveRequest{Gateway: "cabin", Client: "checks",
		Channel: "#sierra-test", Slot: c.Slot}); err != nil || rm.Removed || len(mesh.ChannelCommands()) != n {
		t.Fatalf("second removal: %+v %v", rm, err)
	}
	if len(mesh.Sent()) != 1 {
		t.Fatalf("removals transmitted: %d packets", len(mesh.Sent()))
	}
}

// What an error says about whether anything went out.
func TestChannelCheckErrorsSayWhetherTheNodeMayHaveSent(t *testing.T) {
	// The node takes the send and its answer never arrives: no hash, and
	// the caller is told the node may have sent, and that the channel is
	// still on it.
	lr, mesh, req := checkNode(t, "Cabin Node")
	mesh.Mute(3, 1)
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	c, err := lr.relay.SendChannelCheck(ctx, req)
	cancel()
	if err == nil || c.Hash != "" || !c.SentAt.IsZero() || !c.MaybeSent || c.MaybeHash != vectorHash ||
		!c.MaybeSentAt.Equal(time.Unix(1765400000, 0)) || !c.ChannelLeft || c.Slot != 1 || len(mesh.Sent()) != 1 {
		t.Fatalf("unanswered send: %+v %v, sent %d", c, err, len(mesh.Sent()))
	}
	if rm, err := lr.relay.RemoveChannel(context.Background(), relay.ChannelRemoveRequest{Gateway: "cabin", Client: "checks",
		Channel: "#sierra-test", Slot: c.Slot}); err != nil {
		t.Fatalf("removal: %+v %v", rm, err)
	}
	if name, _ := mesh.ChannelAt(1); name != "" {
		t.Fatalf("slot 1 after the removal: %q", name)
	}

	// The write of the channel is never answered and never lands: nothing
	// was sent for certain, and a removal is owed all the same, since the
	// relay can't know the write didn't land.
	mesh.Lose(32, 1)
	var recorded []int
	req.WillAdd = func(slot int) error { recorded = append(recorded, slot); return nil }
	ctx, cancel = context.WithTimeout(context.Background(), time.Second)
	c, err = lr.relay.SendChannelCheck(ctx, req)
	cancel()
	if err == nil || c.Hash != "" || c.MaybeSent || c.MaybeHash != "" || !c.ChannelLeft || c.ChannelAdded || c.Slot != 1 ||
		len(recorded) != 1 || len(mesh.Sent()) != 1 {
		t.Fatalf("unanswered channel write: %+v %v, sent %d", c, err, len(mesh.Sent()))
	}
	if rm, err := lr.relay.RemoveChannel(context.Background(), relay.ChannelRemoveRequest{Gateway: "cabin", Client: "checks",
		Channel: "#sierra-test", Slot: c.Slot}); err != nil || rm.Removed {
		t.Fatalf("removal of a channel that never landed: %+v %v", rm, err)
	}

	// The caller could not record the removal it would owe: nothing is
	// written and nothing sent.
	stop := errors.New("state not saved")
	req.WillAdd = func(int) error { return stop }
	n := len(mesh.ChannelCommands())
	c, err = lr.relay.SendChannelCheck(context.Background(), req)
	if !errors.Is(err, stop) || c.Hash != "" || c.MaybeSent || c.ChannelLeft || len(mesh.ChannelCommands()) != n || len(mesh.Sent()) != 1 {
		t.Fatalf("WillAdd refused: %+v %v", c, err)
	}

	// No slot for the channel: a certain no, with nothing left behind.
	req.WillAdd = nil
	mesh.SetChannelSlots(1)
	if c, err = lr.relay.SendChannelCheck(context.Background(), req); !errors.Is(err, relay.ErrNoFreeChannel) || c.MaybeSent || c.ChannelLeft {
		t.Fatalf("one-slot node: %+v %v", c, err)
	}
}

// KeepChannel: the channel is written once and stays. The caller is still
// told a removal is owed, and a later confirmed removal takes it off.
func TestChannelCheckKeepsTheChannelWhenAsked(t *testing.T) {
	lr, mesh, req := checkNode(t, "Cabin Node")
	req.KeepChannel = true
	var recorded []int
	req.WillAdd = func(slot int) error { recorded = append(recorded, slot); return nil }
	c, err := lr.relay.SendChannelCheck(context.Background(), req)
	if err != nil || c.Hash != vectorHash || !c.ChannelAdded || !c.ChannelLeft || !c.ChannelKept || c.Slot != 1 || len(recorded) != 1 {
		t.Fatalf("check %+v %v, recorded %v", c, err, recorded)
	}
	if name, _ := mesh.ChannelAt(1); name != "#sierra-test" {
		t.Fatalf("slot 1 holds %q", name)
	}
	// The next check finds it: nothing more is written to the node.
	n := len(mesh.ChannelCommands())
	req.Text = "sierra check 00000002"
	c2, err := lr.relay.SendChannelCheck(context.Background(), req)
	if err != nil || c2.ChannelAdded || c2.ChannelLeft || c2.ChannelKept || len(recorded) != 1 {
		t.Fatalf("second check %+v %v", c2, err)
	}
	for _, cmd := range mesh.ChannelCommands()[n:] {
		if cmd[0] == 32 {
			t.Fatalf("the channel was written again: %x", cmd)
		}
	}
	rm, err := lr.relay.RemoveChannel(context.Background(), relay.ChannelRemoveRequest{Gateway: "cabin", Client: "checks",
		Channel: "#sierra-test", Slot: c.Slot, Pubkey: c.Pubkey, Confirmed: true})
	if err != nil || !rm.Removed {
		t.Fatalf("removal: %+v %v", rm, err)
	}
	if name, _ := mesh.ChannelAt(1); name != "" {
		t.Fatalf("slot 1 after the removal: %q", name)
	}
}

// A write that was never answered, and the channel is in that slot: it may
// be ours or the host's, so it is left alone and reported as present.
func TestRemoveChannelLeavesAnUnconfirmedChannel(t *testing.T) {
	lr, mesh, _ := checkNode(t, "Cabin Node")
	key, _ := meshproto.HashtagChannelKey("#sierra-test")
	mesh.PutChannel(3, "#sierra-test", key)
	rm, err := lr.relay.RemoveChannel(context.Background(), relay.ChannelRemoveRequest{Gateway: "cabin", Client: "checks",
		Channel: "#sierra-test", Slot: 3})
	if err != nil || rm.Removed || !rm.Present {
		t.Fatalf("removal: %+v %v", rm, err)
	}
	if name, k := mesh.ChannelAt(3); name != "#sierra-test" || k != key {
		t.Fatal("an unconfirmed channel was cleared")
	}
	// A slot the node doesn't have: not there, nothing owed.
	if rm, err = lr.relay.RemoveChannel(context.Background(), relay.ChannelRemoveRequest{Gateway: "cabin", Client: "checks",
		Channel: "#sierra-test", Slot: 200, Confirmed: true}); err != nil || rm.Removed || rm.Present {
		t.Fatalf("removal past the last slot: %+v %v", rm, err)
	}
}

// DidAdd is called after the node answered the write and before the send;
// if it fails the slot is emptied again and nothing goes out.
func TestChannelCheckDidAdd(t *testing.T) {
	lr, mesh, req := checkNode(t, "Cabin Node")
	var order []string
	req.WillAdd = func(int) error { order = append(order, "will"); return nil }
	req.DidAdd = func(slot int) error {
		if name, _ := mesh.ChannelAt(slot); name != "#sierra-test" {
			t.Errorf("DidAdd before the channel is on the node: slot %d holds %q", slot, name)
		}
		for _, cmd := range mesh.ChannelCommands() {
			if cmd[0] == 3 {
				t.Error("DidAdd after the send")
			}
		}
		order = append(order, "did")
		return nil
	}
	c, err := lr.relay.SendChannelCheck(context.Background(), req)
	if err != nil || c.Hash != vectorHash || len(order) != 2 || order[1] != "did" {
		t.Fatalf("check %+v %v, order %v", c, err, order)
	}

	req.Text = "sierra check 00000002"
	req.DidAdd = func(int) error { return errors.New("database is locked") }
	c, err = lr.relay.SendChannelCheck(context.Background(), req)
	if err == nil || c.Hash != "" || c.MaybeSent || c.ChannelLeft {
		t.Fatalf("check %+v %v", c, err)
	}
	if name, _ := mesh.ChannelAt(c.Slot); name != "" {
		t.Fatalf("slot %d holds %q after a failed DidAdd", c.Slot, name)
	}
	sends := 0
	for _, cmd := range mesh.ChannelCommands() {
		if cmd[0] == 3 {
			sends++
		}
	}
	if sends != 1 {
		t.Fatalf("%d sends: the second check went out", sends)
	}
}
