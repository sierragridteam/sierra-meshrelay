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
	// The subscribe's own answer, seen during the lease, reached the listener
	// too; it isn't a reading.
	pushesSeen := func() []relay.Push {
		l.mu.Lock()
		defer l.mu.Unlock()
		return append([]relay.Push(nil), l.pushes...)
	}
	for _, p := range pushesSeen() {
		if _, ok := meshops.ParsePush(p.Data); ok && p.Tag == sub.Tag {
			t.Fatalf("a reading before anything changed: %+v", p)
		}
	}

	mesh.Update(rpt.Pubkey, func(r *meshsim.Repeater) { r.BatteryMV = 3900 })
	if mesh.Tick() != 1 {
		t.Fatal("the repeater didn't push")
	}
	var got *relay.Push
	deadline := time.Now().Add(5 * time.Second)
	for got == nil {
		for _, p := range pushesSeen() {
			if p.Tag == sub.Tag && !p.Leased {
				got = &p
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("no push reached the listener: %+v", pushesSeen())
		}
		time.Sleep(10 * time.Millisecond)
	}
	reading, ok := meshops.ParsePush(got.Data)
	if !ok || *reading.Voltage != 3.9 || *reading.TemperatureC != 5 || got.Gateway != "cabin" || got.Pubkey != node.PubkeyHex() {
		t.Fatalf("push %+v reads %+v %v", got, reading, ok)
	}

	// A renewal is one request: no login, no status read.
	logins, statuses := mesh.Logins, mesh.StatusReqs
	renew := req
	renew.SkipLogin, renew.SkipStatus = true, true
	res, err = lr.relay.CheckRepeater(ctx, renew)
	if err != nil || res.Subscription.Outcome != relay.SubscribeGranted || res.Status != nil || res.Access != "" ||
		mesh.Logins != logins || mesh.StatusReqs != statuses {
		t.Fatalf("renewal: %+v (subscription %+v) %v; logins %d, status reads %d", res, res.Subscription, err, mesh.Logins-logins, mesh.StatusReqs-statuses)
	}
	// A status read alone works the same way.
	only := req
	only.SkipLogin, only.Subscribe = true, nil
	if res, err = lr.relay.CheckRepeater(ctx, only); err != nil || *res.Status.BatteryMilliVolts != 3900 || res.Subscription != nil || mesh.Logins != logins {
		t.Fatalf("status only: %+v %v", res, err)
	}

	// The repeater restarted: it has forgotten the login, so a renewal goes
	// unanswered and the check fails as such. A full check subscribes again.
	mesh.Restart(rpt.Pubkey)
	if _, err = lr.relay.CheckRepeater(ctx, renew); !errors.Is(err, meshops.ErrNoMeshReply) {
		t.Fatalf("renewal after a restart: %v", err)
	}
	if res, err = lr.relay.CheckRepeater(ctx, req); err != nil || res.Subscription.Outcome != relay.SubscribeGranted {
		t.Fatalf("after a restart: %+v %v", res.Subscription, err)
	}

	// The ones that can't: each still gives its readings.
	for name, c := range map[string]struct {
		password string
		change   func(*meshsim.Repeater)
		want     string
	}{
		"a guest password":      {"g", func(*meshsim.Repeater) {}, relay.SubscribeNotAllowed},
		"no region":             {"adm", func(r *meshsim.Repeater) { r.Region = "" }, relay.SubscribeNotGranted},
		"firmware before 1.19":  {"adm", func(r *meshsim.Repeater) { r.NoSubscribe = true }, relay.SubscribeNoReply},
		"before 1.19, ro wrong": {"g", func(r *meshsim.Repeater) { r.NoSubscribe = true }, relay.SubscribeNotAllowed},
	} {
		mesh.Update(rpt.Pubkey, func(r *meshsim.Repeater) { r.Region, r.NoSubscribe = "COA", false; c.change(r) })
		before := mesh.Subscribes
		req.Password = c.password
		res, err := lr.relay.CheckRepeater(ctx, req)
		if err != nil || res.Status == nil || res.Subscription == nil || res.Subscription.Outcome != c.want {
			t.Fatalf("%s: %+v (subscription %+v) %v", name, res, res.Subscription, err)
		}
		if c.want == relay.SubscribeNotAllowed && mesh.Subscribes != before {
			t.Fatalf("%s: a request went out that the repeater wouldn't answer", name)
		}
	}
}
