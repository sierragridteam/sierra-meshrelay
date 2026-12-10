package meshops_test

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/sierragridteam/sierra-meshrelay/meshops"
	"github.com/sierragridteam/sierra-meshrelay/meshops/meshsim"
)

// pushes collects the frames a session wasn't waiting for: what the relay's
// listener gets.
type pushes chan []byte

func sessionWithPushes(n *meshsim.Node) (*meshops.Session, pushes) {
	var s *meshops.Session
	out := make(pushes, 16)
	deliver := func(f []byte) {
		if len(f) > 0 && f[0] == 0x8C {
			select {
			case out <- append([]byte(nil), f...):
			default:
			}
		}
		s.Deliver(f)
	}
	s = meshops.NewSession(func(f []byte) error {
		if !n.Handle(f, deliver) {
			s.Deliver([]byte{1, 1})
		}
		return nil
	})
	s.MinMeshTimeout, s.MaxMeshTimeout = 200*time.Millisecond, 300*time.Millisecond
	return s, out
}

func rpt() *meshsim.Repeater {
	return &meshsim.Repeater{Pubkey: pk(1), Name: "Ridge RPT", AdminPassword: "adm", GuestPassword: "gst",
		ROPassword: "ro", Region: "COA", BatteryMV: 4012, UptimeS: 3600, TempC: 21.5}
}

var ask = meshops.Subscription{Tag: [4]byte{0xDE, 0xAD, 0xBE, 0xEF}, For: 2 * time.Hour,
	Deltas: []meshops.Delta{meshops.VoltageDelta(0.05), meshops.TemperatureDelta(2)}}

func TestLoginRoles(t *testing.T) {
	ctx := context.Background()
	r := rpt()
	for pw, want := range map[string]string{"gst": "guest", "ro": "read_only", "adm": "admin"} {
		s := session(meshsim.New(r))
		l, err := s.Login(ctx, r.Pubkey, pw)
		if err != nil || l.Access() != want || l.CanSubscribe() != (want != "guest") {
			t.Fatalf("%s: %+v %v", pw, l, err)
		}
	}
	// A node that once logged in as admin is saved as one: whatever shared
	// password it uses later, and across a restart, the repeater says admin.
	n := meshsim.New(r)
	s := session(n)
	for _, pw := range []string{"adm", "gst", "ro"} {
		if l, err := s.Login(ctx, r.Pubkey, pw); err != nil || l.Access() != "admin" {
			t.Fatalf("%s after admin: %+v %v", pw, l, err)
		}
		n.Restart(r.Pubkey)
	}
	// What the roles are on the wire: 0 guest, 1 read-only, 2 read-write, 3 admin.
	for perms, want := range map[byte]string{0: "guest", 1: "read_only", 2: "read_only", 3: "admin", 0x81: "read_only"} {
		if got := (meshops.Login{Permissions: perms}).Access(); got != want {
			t.Errorf("permissions %#x: %s", perms, got)
		}
	}
}

func TestSubscribeAndPush(t *testing.T) {
	ctx := context.Background()
	r := rpt()
	n := meshsim.New(r)
	s, got := sessionWithPushes(n)
	if _, err := s.Login(ctx, r.Pubkey, "ro"); err != nil {
		t.Fatal(err)
	}
	g, err := s.Subscribe(ctx, r.Pubkey, ask)
	if err != nil || g.For != time.Hour || g.Scope != "COA" {
		t.Fatalf("granted %+v %v", g, err)
	}
	if tag, ok := n.Subscribed(r.Pubkey); !ok || tag != ask.Tag {
		t.Fatalf("the repeater holds %x %v", tag, ok)
	}
	if f := <-got; meshopsIsReading(f) { // the subscribe's own answer
		t.Fatalf("the grant reads as a push: % x", f)
	}

	// The repeater has never pushed to this node, so its first look does.
	if n.Tick() != 1 {
		t.Fatal("no first push")
	}
	if p, ok := meshops.ParsePush((<-got)[6:]); !ok || *p.Voltage != 4.01 {
		t.Fatalf("first push %+v %v", p, ok)
	}
	// Nothing moved, or not by enough: no push.
	n.Update(r.Pubkey, func(r *meshsim.Repeater) { r.BatteryMV, r.TempC = 4050, 23 })
	if n.Tick() != 0 {
		t.Fatal("pushed for a change under the thresholds")
	}
	// A renewal doesn't start the measure again: slow drift adds up.
	if _, err := s.Subscribe(ctx, r.Pubkey, ask); err != nil {
		t.Fatal(err)
	}
	<-got
	if n.Tick() != 0 {
		t.Fatal("a renewal made the repeater push")
	}
	n.Update(r.Pubkey, func(r *meshsim.Repeater) { r.BatteryMV = 3940 })
	if n.Tick() != 1 {
		t.Fatal("no push for 0.07 V since the last push")
	}
	f := <-got
	if [4]byte(f[2:6]) != ask.Tag {
		t.Fatalf("tag % x", f[2:6])
	}
	p, ok := meshops.ParsePush(f[6:])
	if !ok || *p.Voltage != 3.94 || *p.TemperatureC != 23 || time.Since(p.At).Abs() > time.Minute {
		t.Fatalf("push %+v %v", p, ok)
	}
	// The next is measured from what that push carried.
	if n.Tick() != 0 {
		t.Fatal("pushed again with nothing new")
	}

	if err := s.Unsubscribe(ctx, r.Pubkey); err != nil {
		t.Fatal(err)
	}
	n.Update(r.Pubkey, func(r *meshsim.Repeater) { r.TempC = 40 })
	if _, ok := n.Subscribed(r.Pubkey); ok || n.Tick() != 0 {
		t.Fatal("still subscribed")
	}
}

func TestSubscribeRefusals(t *testing.T) {
	ctx := context.Background()
	r := rpt()
	n := meshsim.New(r)
	s := session(n)

	// A guest isn't answered.
	if _, err := s.Login(ctx, r.Pubkey, "gst"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Subscribe(ctx, r.Pubkey, ask); !errors.Is(err, meshops.ErrNoMeshReply) {
		t.Fatalf("guest: %v", err)
	}
	// A repeater with no region has nowhere to push.
	n.Update(r.Pubkey, func(r *meshsim.Repeater) { r.Region = "" })
	if _, err := s.Login(ctx, r.Pubkey, "adm"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Subscribe(ctx, r.Pubkey, ask); !errors.Is(err, meshops.ErrNotGranted) {
		t.Fatalf("no region: %v", err)
	}
	// Firmware before 1.19 doesn't know the request.
	n.Update(r.Pubkey, func(r *meshsim.Repeater) { r.Region, r.NoSubscribe = "COA", true })
	if _, err := s.Subscribe(ctx, r.Pubkey, ask); !errors.Is(err, meshops.ErrNoMeshReply) {
		t.Fatalf("old firmware: %v", err)
	}
	// And a restart forgets a subscription.
	n.Update(r.Pubkey, func(r *meshsim.Repeater) { r.NoSubscribe = false })
	if _, err := s.Subscribe(ctx, r.Pubkey, ask); err != nil {
		t.Fatal(err)
	}
	n.Restart(r.Pubkey)
	if _, ok := n.Subscribed(r.Pubkey); ok {
		t.Fatal("survived a restart")
	}

	// A node that doesn't keep the repeater as a contact can't read its
	// pushes: they are sent, and lost.
	if _, err := s.Subscribe(ctx, r.Pubkey, ask); err != nil {
		t.Fatal(err)
	}
	if err := s.RemoveContact(ctx, r.Pubkey); err != nil {
		t.Fatal(err)
	}
	sent, heard := n.Tick(), make(chan []byte, 1)
	n.Handle([]byte{4}, func(f []byte) {
		if len(f) > 0 && f[0] == 0x8C {
			heard <- f
		}
	})
	select {
	case f := <-heard:
		t.Fatalf("a push from a repeater that isn't a contact: % x", f)
	case <-time.After(100 * time.Millisecond):
	}
	if sent != 1 {
		t.Fatalf("%d pushes sent", sent)
	}

	// Thresholds, tags and lifetimes a repeater can't use never go out.
	before := n.Subscribes
	for name, sub := range map[string]meshops.Subscription{
		"none":         {Tag: ask.Tag, For: time.Hour},
		"too many":     {Tag: ask.Tag, For: time.Hour, Deltas: make([]meshops.Delta, 4, 4)},
		"zero":         {Tag: ask.Tag, For: time.Hour, Deltas: []meshops.Delta{meshops.VoltageDelta(0)}},
		"unknown":      {Tag: ask.Tag, For: time.Hour, Deltas: []meshops.Delta{{Channel: 1, Type: 104, Value: 5}}},
		"too large":    {Tag: ask.Tag, For: time.Hour, Deltas: []meshops.Delta{meshops.TemperatureDelta(5000)}},
		"not a number": {Tag: ask.Tag, For: time.Hour, Deltas: []meshops.Delta{meshops.VoltageDelta(math.NaN())}},
		"zero tag":     {For: time.Hour, Deltas: ask.Deltas},
	} {
		for i := range sub.Deltas {
			if sub.Deltas[i].Type == 0 && name == "too many" {
				sub.Deltas[i] = meshops.VoltageDelta(1)
			}
		}
		if _, err := s.Subscribe(ctx, r.Pubkey, sub); err == nil {
			t.Errorf("%s: sent", name)
		}
	}
	if n.Subscribes != before {
		t.Fatalf("%d requests went out", n.Subscribes-before)
	}
}

// No lifetime asked for means the longest, not a second.
func TestSubscribeDefaultsToTheLongest(t *testing.T) {
	ctx := context.Background()
	r := rpt()
	s := session(meshsim.New(r))
	if _, err := s.Login(ctx, r.Pubkey, "ro"); err != nil {
		t.Fatal(err)
	}
	for _, d := range []time.Duration{0, 5 * time.Hour} {
		g, err := s.Subscribe(ctx, r.Pubkey, meshops.Subscription{Tag: ask.Tag, For: d, Deltas: ask.Deltas})
		if err != nil || g.For != time.Hour {
			t.Fatalf("asked for %v: %+v %v", d, g, err)
		}
	}
}

func meshopsIsReading(f []byte) bool {
	_, ok := meshops.ParsePush(f[6:])
	return ok
}

// A push that arrives while a status request to the same repeater is out
// is handed over by the companion as the status reply. It isn't read as
// one, however many sensors the repeater has: the caller is told, at once.
func TestPushIsNotTakenForStatus(t *testing.T) {
	ctx := context.Background()
	for name, sensors := range map[string][]byte{
		"plain": nil,
		// Three current-sensor channels: 44 bytes of LPP, as long as a status.
		"sensor-rich": {2, 116, 1, 2, 2, 117, 0, 9, 2, 128, 0, 7, 3, 116, 1, 2, 3, 117, 0, 9, 3, 128, 0, 7,
			4, 116, 1, 2, 4, 117, 0, 9, 4, 128, 0, 7},
	} {
		r := rpt()
		r.Sensors = sensors
		n := meshsim.New(r)
		n.MeshDelay = 60 * time.Millisecond
		s := session(n)
		s.MinMeshTimeout, s.MaxMeshTimeout = 5*time.Second, 5*time.Second
		if _, err := s.Login(ctx, r.Pubkey, "ro"); err != nil {
			t.Fatal(err)
		}
		if _, err := s.Subscribe(ctx, r.Pubkey, ask); err != nil {
			t.Fatal(err)
		}
		go func() {
			time.Sleep(20 * time.Millisecond) // the request is out, its reply isn't back
			n.Tick()
		}()
		start := time.Now()
		st, err := s.Status(ctx, r.Pubkey)
		if !errors.Is(err, meshops.ErrDisplaced) || time.Since(start) > 2*time.Second {
			t.Fatalf("%s: a push read as status: %+v %v after %v", name, st, err, time.Since(start))
		}
		// Asked again, it answers.
		if st, err = s.Status(ctx, r.Pubkey); err != nil || *st.BatteryMilliVolts != 4012 {
			t.Fatalf("%s: status %+v %v", name, st, err)
		}
	}
}

func TestParsePushRefusesWhatIsNotOne(t *testing.T) {
	for name, b := range map[string][]byte{
		"empty":          nil,
		"timestamp only": {1, 2, 3, 4},
		"a grant":        {0x10, 0x0E, 0, 0, 'C', 'O', 'A'},
		"a long grant":   {0x10, 0x0E, 0, 0, 'S', 'I', 'E', 'R', 'R', 'A', '-', 'N', 'E', 'V', 'A', 'D', 'A'},
		"no voltage":     {1, 2, 3, 4, 1, 103, 0, 50},
		"cut short":      {1, 2, 3, 4, 1, 116, 1, 144, 1, 103, 0},
		"a status":       append([]byte{0xAC, 0x0F, 0, 0, 0x92, 0xFF, 0xA6, 0xFF}, make([]byte, 48)...),
		"other values":   {1, 2, 3, 4, 2, 104, 50, 2, 104, 51},
	} {
		if p, ok := meshops.ParsePush(b); ok {
			t.Errorf("%s: %+v", name, p)
		}
	}
}
