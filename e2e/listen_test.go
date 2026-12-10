package e2e

import (
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/sierragridteam/sierra-meshrelay/internal/bridge"
	"github.com/sierragridteam/sierra-meshrelay/meshproto"
	"github.com/sierragridteam/sierra-meshrelay/relay"
)

type listener struct {
	mu     sync.Mutex
	pushes []relay.Push
	heard  []relay.HeardPacket
	spans  int
}

func (l *listener) Push(p relay.Push) { l.mu.Lock(); l.pushes = append(l.pushes, p); l.mu.Unlock() }
func (l *listener) Heard(h relay.Heard) {
	l.mu.Lock()
	l.heard = append(l.heard, h.Packets...)
	l.spans++
	l.mu.Unlock()
}

// TestLocalListening: with nobody holding a lease, a telemetry push and the
// packets the radio hears reach the relay's listener through the real bridge;
// nothing else the node sends does.
func TestLocalListening(t *testing.T) {
	lr := startRelay(t, func(c *relay.Config) { c.Listen = []string{relay.ListenHeard, relay.ListenPushes} })
	l := &listener{}
	lr.relay.SetListener(l)
	tok := lr.createGateway("cabin")
	node := startNode(t, "Cabin Node")
	b, _ := startBridge(t, lr, "cabin", tok, node, func(o *bridge.Options) {
		o.HeardInterval = 20 * time.Millisecond
	})
	d := lr.waitGateway("cabin", "listening", func(d gatewayDetail) bool { return connected(d) && b.Status().SharesHeard })
	_ = d

	push := []byte{meshproto.PushBinaryResponse, 0, 9, 8, 7, 6, 1, 116, 0x01, 0x9A}
	rx := append([]byte{meshproto.PushLogRxData, 0x10, 0xB0, 0x15, 0x01, 0x7C, 0xA1, 0x11, 0x22}, "message text"...)
	for _, f := range [][]byte{{0x83}, rx, push, {0x80, 1, 2, 3}} {
		if err := node.Push(f); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		l.mu.Lock()
		np, nh := len(l.pushes), len(l.heard)
		l.mu.Unlock()
		if np == 1 && nh == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("pushes %d, heard %d", np, nh)
		}
		time.Sleep(10 * time.Millisecond)
	}
	p, h := l.pushes[0], l.heard[0]
	if p.Gateway != "cabin" || p.Pubkey != node.PubkeyHex() || p.Tag != [4]byte{9, 8, 7, 6} || !slices.Equal(p.Data, push[6:]) {
		t.Fatalf("push %+v", p)
	}
	if h.Kind != meshproto.PayloadGroupText || h.Path != "7c" || h.SNR != 4 || h.RSSI != -80 || h.Channel != "a1" {
		t.Fatalf("heard %+v", h)
	}
	if m := lr.relay.Metrics(); m.Pushes != 1 || m.HeardPackets != 1 || m.FramesFromNode != 0 {
		t.Fatalf("metrics %+v", m)
	}
}
