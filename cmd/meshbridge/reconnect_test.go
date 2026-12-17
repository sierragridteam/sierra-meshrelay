package main

import (
	"errors"
	"testing"
	"time"

	"github.com/sierragridteam/sierra-meshrelay/meshproto"
)

func states(ss ...string) func() (string, error) {
	i := 0
	return func() (string, error) {
		s := ss[min(i, len(ss)-1)]
		i++
		return s, nil
	}
}

// A node that was connected must be seen to drop before "connected" means
// the new link, so reconnect doesn't report the old one.
func TestWaitForNodeWaitsForTheOldLinkToDrop(t *testing.T) {
	calls := 0
	st := states(meshproto.NodeConnected, meshproto.NodeDisconnected, meshproto.NodeConnected)
	err := waitForNode(true, time.Millisecond, time.Second, func() (string, error) { calls++; return st() })
	if err != nil || calls != 3 {
		t.Fatalf("err %v after %d polls, want 3", err, calls)
	}
}

func TestWaitForNodeReturnsAtConnected(t *testing.T) {
	calls := 0
	st := states(meshproto.NodeDisconnected, meshproto.NodeConnected)
	if err := waitForNode(false, time.Millisecond, time.Second, func() (string, error) { calls++; return st() }); err != nil || calls != 2 {
		t.Fatalf("err %v after %d polls, want 2", err, calls)
	}
}

func TestWaitForNodeGivesUp(t *testing.T) {
	start := time.Now()
	if err := waitForNode(false, time.Millisecond, 20*time.Millisecond, states(meshproto.NodeDisconnected)); err != nil {
		t.Fatal(err)
	}
	if time.Since(start) > time.Second {
		t.Fatal("didn't give up at the timeout")
	}
}

func TestWaitForNodeReturnsErrors(t *testing.T) {
	boom := errors.New("boom")
	if err := waitForNode(false, time.Millisecond, time.Second, func() (string, error) { return "", boom }); !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
}

func onlines(seq ...bool) func() (bool, error) {
	i := 0
	return func() (bool, error) {
		on := seq[min(i, len(seq)-1)]
		i++
		return on, nil
	}
}

func TestWaitForRestart(t *testing.T) {
	ms := time.Millisecond
	for name, tc := range map[string]struct {
		seq  []bool
		want int
	}{
		"went away and came back": {[]bool{true, false, false, true}, restartDone},
		"never went away":         {[]bool{true}, restartNotSeen},
		"went away for good":      {[]bool{true, false}, restartNotBack},
	} {
		got, err := waitForRestart(ms, 20*ms, 60*ms, onlines(tc.seq...))
		if err != nil || got != tc.want {
			t.Errorf("%s: got %d, %v; want %d", name, got, err, tc.want)
		}
	}
	// A poll that fails in the middle doesn't lose the verdict.
	boom := errors.New("boom")
	seq := onlines(true, false, false, true)
	n := 0
	got, err := waitForRestart(ms, 20*ms, time.Second, func() (bool, error) {
		if n++; n == 2 {
			return false, boom
		}
		return seq()
	})
	if err != nil || got != restartDone {
		t.Fatalf("with one failed poll: got %d, %v", got, err)
	}
	// Nothing but errors: the error comes back.
	if _, err := waitForRestart(ms, 20*ms, 40*ms, func() (bool, error) { return false, boom }); !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
}

func TestRestartFunc(t *testing.T) {
	if restartFunc(false, func() {}) != nil {
		t.Fatal("a bridge run by hand must not exit when the relay asks for a restart")
	}
	called := false
	restartFunc(true, func() { called = true })()
	if !called {
		t.Fatal("a service's restart doesn't end the bridge")
	}
}
