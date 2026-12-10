package e2e

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/sierragridteam/sierra-meshrelay/meshops"
	"github.com/sierragridteam/sierra-meshrelay/meshops/meshsim"
	"github.com/sierragridteam/sierra-meshrelay/relay"
)

// TestTelemetryPushEndToEnd: a check subscribes to a repeater through a
// gateway; the lease ends; the repeater's battery sags; its push crosses the
// node, the idle bridge and the relay to the listener, tagged as asked.
// Then the rest of a subscription's life: a renewal without a login, a
// repeater that restarted, and the ones that can't be subscribed to.
func TestTelemetryPushEndToEnd(t *testing.T) {
	lr := startRelay(t, withSecretKey, func(c *relay.Config) { c.Listen = []string{relay.ListenPushes} })
	l := &listener{}
	lr.relay.SetListener(l)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	rpt := &meshsim.Repeater{Pubkey: hexKey("d"), Name: "Peak", GuestPassword: "g", ROPassword: "ro", AdminPassword: "adm",
		Region: "COA", BatteryMV: 4100, TempC: 5}
	mesh := meshsim.New(rpt)
	node := startMeshNode(t, "cabin", mesh)
	startBridge(t, lr, "cabin", lr.createGateway("cabin"), node)
	lr.waitGateway("cabin", "online", connected)

	sub := &meshops.Subscription{Tag: [4]byte{1, 2, 3, 4}, For: time.Hour,
		Deltas: []meshops.Delta{meshops.VoltageDelta(0.05), meshops.TemperatureDelta(2)}}
	req := relay.CheckRequest{Gateway: "cabin", Client: "telemetry", Priority: relay.PriorityBackground,
		Pubkey: rpt.Pubkey, Password: "ro", OnlyIfKnown: true, Subscribe: sub}
	res, err := lr.relay.CheckRepeater(ctx, req)
	if err != nil || res.Access != meshops.AccessReadOnly || res.Status == nil || res.Subscription == nil ||
		res.Subscription.Outcome != relay.SubscribeGranted || res.Subscription.For() != time.Hour || res.Subscription.Scope != "COA" {
		t.Fatalf("check: %+v (subscription %+v) %v", res, res.Subscription, err)
	}
	lr.waitGateway("cabin", "lease released", func(d gatewayDetail) bool { return d.Lease == nil })
	pushesSeen := func() []relay.Push {
		l.mu.Lock()
		defer l.mu.Unlock()
		return append([]relay.Push(nil), l.pushes...)
	}
	// readings are the telemetry pushes that reached the listener while
	// nobody held the gateway. The subscribe's own answer, seen during the
	// lease, reached it too, and isn't one.
	readings := func() (out []meshops.PushReading) {
		for _, p := range pushesSeen() {
			if r, ok := meshops.ParsePush(p.Data); ok && p.Tag == sub.Tag && !p.Leased && p.Gateway == "cabin" && p.Pubkey == node.PubkeyHex() {
				out = append(out, r)
			}
		}
		return out
	}
	waitReadings := func(n int) meshops.PushReading {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for len(readings()) < n {
			if time.Now().After(deadline) {
				t.Fatalf("%d readings reached the listener, want %d: %+v", len(readings()), n, pushesSeen())
			}
			time.Sleep(10 * time.Millisecond)
		}
		if len(readings()) != n {
			t.Fatalf("%d readings, want %d", len(readings()), n)
		}
		return readings()[n-1]
	}
	if len(readings()) != 0 {
		t.Fatalf("a reading before the repeater looked: %+v", readings())
	}
	// The repeater's first look pushes: it has nothing to compare with.
	if mesh.Tick() != 1 {
		t.Fatal("no first push")
	}
	if first := waitReadings(1); *first.Voltage != 4.1 {
		t.Fatalf("first push %+v", first)
	}
	if mesh.Tick() != 0 {
		t.Fatal("pushed with nothing changed")
	}
	mesh.Update(rpt.Pubkey, func(r *meshsim.Repeater) { r.BatteryMV = 3900 })
	if mesh.Tick() != 1 {
		t.Fatal("the repeater didn't push")
	}
	reading := waitReadings(2)
	if *reading.Voltage != 3.9 || *reading.TemperatureC != 5 {
		t.Fatalf("push reads %+v", reading)
	}

	// A renewal is one request: no login, no status read.
	logins, statuses, _ := mesh.Counts()
	renew := req
	renew.SkipLogin, renew.SkipStatus = true, true
	res, err = lr.relay.CheckRepeater(ctx, renew)
	if l, st, _ := mesh.Counts(); err != nil || res.Subscription.Outcome != relay.SubscribeGranted || res.Status != nil ||
		res.Access != "" || l != logins || st != statuses {
		t.Fatalf("renewal: %+v (subscription %+v) %v; logins %d, status reads %d", res, res.Subscription, err, l-logins, st-statuses)
	}
	// A status read alone works the same way.
	only := req
	only.SkipLogin, only.Subscribe = true, nil
	if l, _, _ := mesh.Counts(); func() bool { res, err = lr.relay.CheckRepeater(ctx, only); return true }() &&
		(err != nil || *res.Status.BatteryMilliVolts != 3900 || res.Subscription != nil) {
		t.Fatalf("status only: %+v %v", res, err)
	} else if l2, _, _ := mesh.Counts(); l2 != logins || l != logins {
		t.Fatalf("status only logged in")
	}
	// A check that asks for nothing is refused before it takes the gateway.
	nothing := only
	nothing.SkipStatus = true
	if _, err = lr.relay.CheckRepeater(ctx, nothing); err == nil {
		t.Fatal("a check of nothing succeeded")
	}

	// A push that lands while the status read is out takes its reply's
	// place. The read is asked once more; the working route isn't reset.
	mesh.MeshDelay = 80 * time.Millisecond
	mesh.Update(rpt.Pubkey, func(r *meshsim.Repeater) { r.BatteryMV = 3700 })
	stop := make(chan struct{})
	_, st0, _ := mesh.Counts()
	go func() {
		for ; ; time.Sleep(2 * time.Millisecond) {
			select {
			case <-stop:
				return
			default:
			}
			if _, st, _ := mesh.Counts(); st > st0 {
				mesh.Tick()
				return
			}
		}
	}()
	_, before, _ := mesh.Counts()
	res, err = lr.relay.CheckRepeater(ctx, only)
	close(stop)
	if _, after, _ := mesh.Counts(); err != nil || *res.Status.BatteryMilliVolts != 3700 || res.PathReset || after-before != 2 {
		t.Fatalf("push during the status read: %+v %v (path reset %v, %d status requests)", res, err, res.PathReset, after-before)
	}
	mesh.MeshDelay = 20 * time.Millisecond

	// The repeater restarted: it has forgotten the login, so a renewal goes
	// unanswered and the check fails as such. A full check subscribes again.
	mesh.Restart(rpt.Pubkey)
	if _, err = lr.relay.CheckRepeater(ctx, renew); !errors.Is(err, meshops.ErrNoMeshReply) {
		t.Fatalf("renewal after a restart: %v", err)
	}
	if res, err = lr.relay.CheckRepeater(ctx, req); err != nil || res.Subscription.Outcome != relay.SubscribeGranted {
		t.Fatalf("after a restart: %+v %v", res.Subscription, err)
	}

	// The ones that can't: each still gives its readings. In this order: the
	// admin login is last, because the repeater saves this node as an admin
	// from then on.
	for _, c := range []struct {
		name, password string
		change         func(*meshsim.Repeater)
		want           string
	}{
		{"a guest password", "g", func(*meshsim.Repeater) {}, relay.SubscribeNotAllowed},
		{"no region", "ro", func(r *meshsim.Repeater) { r.Region = "" }, relay.SubscribeNotGranted},
		{"before 1.19, guest", "g", func(r *meshsim.Repeater) { r.NoSubscribe = true }, relay.SubscribeNotAllowed},
		{"before 1.19, admin", "adm", func(r *meshsim.Repeater) { r.NoSubscribe = true }, relay.SubscribeNoReply},
	} {
		mesh.Restart(rpt.Pubkey)
		mesh.Update(rpt.Pubkey, func(r *meshsim.Repeater) { r.Region, r.NoSubscribe = "COA", false; c.change(r) })
		_, _, before := mesh.Counts()
		req.Password = c.password
		res, err := lr.relay.CheckRepeater(ctx, req)
		if err != nil || res.Status == nil || res.Subscription == nil || res.Subscription.Outcome != c.want {
			t.Fatalf("%s: %+v (subscription %+v) %v", c.name, res, res.Subscription, err)
		}
		if _, _, after := mesh.Counts(); c.want == relay.SubscribeNotAllowed && after != before {
			t.Fatalf("%s: a request went out that the repeater wouldn't answer", c.name)
		}
	}
}

// A bare renewal through a node that doesn't keep the repeater asks
// nothing and says so; it isn't a success.
func TestBareRenewalNeedsTheContact(t *testing.T) {
	lr := startRelay(t, withSecretKey)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rpt := &meshsim.Repeater{Pubkey: hexKey("d"), Name: "Peak", ROPassword: "ro", Region: "COA", BatteryMV: 4100}
	mesh := meshsim.New()
	mesh.AddInRange(rpt)
	startBridge(t, lr, "cabin", lr.createGateway("cabin"), startMeshNode(t, "cabin", mesh))
	lr.waitGateway("cabin", "online", connected)
	_, err := lr.relay.CheckRepeater(ctx, relay.CheckRequest{Gateway: "cabin", Client: "telemetry", Pubkey: rpt.Pubkey, Password: "ro",
		SkipLogin: true, SkipStatus: true,
		Subscribe: &meshops.Subscription{Tag: [4]byte{1, 2, 3, 4}, Deltas: []meshops.Delta{meshops.VoltageDelta(0.05)}}})
	if !errors.Is(err, relay.ErrNotKnown) || mesh.HasContact(rpt.Pubkey) {
		t.Fatalf("bare renewal with no contact: %v", err)
	}
}

// A status read without a login that goes unanswered doesn't reset the
// route or flood: the repeater has more likely forgotten the node.
func TestUnansweredStatusWithoutLoginDoesNotFlood(t *testing.T) {
	lr := startRelay(t, withSecretKey)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	rpt := &meshsim.Repeater{Pubkey: hexKey("d"), Name: "Peak", GuestPassword: "g", BatteryMV: 4100}
	mesh := meshsim.New(rpt)
	startBridge(t, lr, "cabin", lr.createGateway("cabin"), startMeshNode(t, "cabin", mesh))
	lr.waitGateway("cabin", "online", connected)
	req := relay.CheckRequest{Gateway: "cabin", Client: "telemetry", Pubkey: rpt.Pubkey, Password: "g", OnlyIfKnown: true}
	if _, err := lr.relay.CheckRepeater(ctx, req); err != nil { // learns the direct route
		t.Fatal(err)
	}
	mesh.SetUnreachable(rpt.Pubkey, true)
	req.SkipLogin = true
	res, err := lr.relay.CheckRepeater(ctx, req)
	if !errors.Is(err, meshops.ErrNoMeshReply) || res.PathReset {
		t.Fatalf("%v; path reset %v", err, res.PathReset)
	}
	// With a login it does, as before.
	req.SkipLogin = false
	if res, err = lr.relay.CheckRepeater(ctx, req); !errors.Is(err, meshops.ErrNoMeshReply) || !res.PathReset {
		t.Fatalf("with a login: %v; path reset %v", err, res.PathReset)
	}
}

// A read-only password means nothing to firmware before 1.19: the login is
// refused, and the check says so.
func TestReadOnlyPasswordOnOldFirmware(t *testing.T) {
	lr := startRelay(t, withSecretKey)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rpt := &meshsim.Repeater{Pubkey: hexKey("d"), Name: "Peak", GuestPassword: "g", ROPassword: "ro", NoSubscribe: true, BatteryMV: 4100}
	startBridge(t, lr, "cabin", lr.createGateway("cabin"), startMeshNode(t, "cabin", meshsim.New(rpt)))
	lr.waitGateway("cabin", "online", connected)
	_, err := lr.relay.CheckRepeater(ctx, relay.CheckRequest{Gateway: "cabin", Client: "telemetry", Pubkey: rpt.Pubkey, Password: "ro", OnlyIfKnown: true})
	if !errors.Is(err, meshops.ErrLoginFailed) {
		t.Fatalf("read-only password on 1.18: %v", err)
	}
}

// A check that adds the repeater to the node's contacts, and removes it
// after, doesn't subscribe: the node couldn't read the pushes.
func TestNoSubscriptionThroughATemporaryContact(t *testing.T) {
	lr := startRelay(t, withSecretKey)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	rpt := &meshsim.Repeater{Pubkey: hexKey("d"), Name: "Peak", ROPassword: "ro", Region: "COA", BatteryMV: 4100}
	mesh := meshsim.New() // in range, not a contact
	mesh.AddInRange(rpt)
	startBridge(t, lr, "cabin", lr.createGateway("cabin"), startMeshNode(t, "cabin", mesh))
	lr.waitGateway("cabin", "online", connected)
	res, err := lr.relay.CheckRepeater(ctx, relay.CheckRequest{Gateway: "cabin", Client: "telemetry", Pubkey: rpt.Pubkey, Password: "ro",
		Subscribe: &meshops.Subscription{Tag: [4]byte{1, 2, 3, 4}, Deltas: []meshops.Delta{meshops.VoltageDelta(0.05)}}})
	if _, _, subs := mesh.Counts(); err != nil || res.Status == nil || res.Subscription.Outcome != relay.SubscribeNotKnown || subs != 0 || mesh.HasContact(rpt.Pubkey) {
		t.Fatalf("%+v (subscription %+v) %v; %d subscribe requests", res, res.Subscription, err, subs)
	}
}
