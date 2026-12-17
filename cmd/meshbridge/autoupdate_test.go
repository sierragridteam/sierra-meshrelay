package main

import (
	"bytes"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sierragridteam/sierra-meshrelay/internal/update"
	"github.com/sierragridteam/sierra-meshrelay/meshproto"
)

func stage(t *testing.T, dir, version string, ready bool) {
	t.Helper()
	d := filepath.Join(dir, update.StageDir)
	if err := os.MkdirAll(d, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(d, "version"), []byte(version), 0o600); err != nil {
		t.Fatal(err)
	}
	if ready {
		if err := update.MarkReady(dir); err != nil {
			t.Fatal(err)
		}
	}
}

func testLog() (*slog.Logger, *bytes.Buffer) {
	var buf bytes.Buffer
	return slog.New(slog.NewTextHandler(&buf, nil)), &buf
}

func TestReportStalled(t *testing.T) {
	dir := t.TempDir()
	log, out := testLog()
	u := &autoUpdater{dir: dir, log: log}

	if u.reportStalled(time.Minute, "the task hasn't run it") {
		t.Fatal("stalled with nothing staged")
	}
	stage(t, dir, "v1.2.0", true)
	if !u.reportStalled(15*time.Minute, "the task hasn't run it") {
		t.Fatal("not stalled with an update ready")
	}
	if s := out.String(); !strings.Contains(s, "level=WARN") || !strings.Contains(s, "version=v1.2.0") ||
		!strings.Contains(s, "the task hasn't run it") || !strings.Contains(s, "apply-update") {
		t.Fatalf("warning:\n%s", s)
	}

	// A failed attempt at an older version doesn't explain this one.
	out.Reset()
	_ = update.WriteResult(dir, update.Result{Version: "v1.1.0", Error: "old trouble"})
	u.reportStalled(time.Hour, "the task hasn't run it")
	if strings.Contains(out.String(), "old trouble") {
		t.Fatalf("reported an older attempt:\n%s", out)
	}
	// A failed attempt at this one does.
	out.Reset()
	_ = update.WriteResult(dir, update.Result{Version: "v1.2.0", Error: "can't stop the service"})
	u.reportStalled(time.Hour, "the task hasn't run it")
	if s := out.String(); !strings.Contains(s, "the last attempt failed: can't stop the service") || strings.Contains(s, "hasn't run it") {
		t.Fatalf("warning:\n%s", s)
	}

	// Once installed (or discarded), the update isn't waiting any more.
	_ = update.Discard(dir)
	if u.reportStalled(time.Hour, "") {
		t.Fatal("stalled after the stage went away")
	}
}

func TestReportApplied(t *testing.T) {
	dir := t.TempDir()
	log, out := testLog()
	reportApplied(dir, log)
	if out.Len() != 0 {
		t.Fatalf("reported with no result:\n%s", out)
	}

	_ = update.WriteResult(dir, update.Result{Version: "v1.2.0", Was: "v1.1.0", Installed: true})
	reportApplied(dir, log)
	if s := out.String(); !strings.Contains(s, "level=INFO") || !strings.Contains(s, `msg="update installed"`) || !strings.Contains(s, "was=v1.1.0") {
		t.Fatalf("installed:\n%s", s)
	}
	out.Reset()
	reportApplied(dir, log)
	if out.Len() != 0 {
		t.Fatalf("reported twice:\n%s", out)
	}

	_ = update.WriteResult(dir, update.Result{Version: "v1.2.0", Was: "v1.1.0", Error: "the new binary didn't run"})
	reportApplied(dir, log)
	if s := out.String(); !strings.Contains(s, "level=ERROR") || !strings.Contains(s, "the new binary didn't run") {
		t.Fatalf("failed:\n%s", s)
	}
}

// An offer can reach a bridge before the release is published. The failed
// download must not stop the bridge from trying when the release is
// offered again.
func TestOfferRetriedAfterFailedDownload(t *testing.T) {
	old := version
	version = "v0.0.1"
	defer func() { version = old }()

	var gets atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		gets.Add(1)
		http.NotFound(w, nil)
	}))
	defer srv.Close()

	log, buf := testLog()
	u := &autoUpdater{dir: t.TempDir(), log: log, managed: true, allowHTTP: true, backoff: time.Millisecond}
	m := meshproto.UpdateAvailable{Type: meshproto.TypeUpdateAvailable, Version: "v0.0.2", URL: srv.URL + "/v0.0.2"}

	u.offer(m)
	first := gets.Load()
	if first != 3 {
		t.Fatalf("first offer made %d requests, want 3 attempts", first)
	}
	if !strings.Contains(buf.String(), "until it is offered again") {
		t.Fatalf("log doesn't say the update will be retried:\n%s", buf)
	}
	u.offer(m)
	if gets.Load() == first {
		t.Fatal("the second offer of a release that couldn't be downloaded was ignored")
	}
}

// offerTwice offers a release served by handler twice and returns how many
// requests each offer made.
func offerTwice(t *testing.T, handler http.HandlerFunc) (first, second int32, logs string) {
	t.Helper()
	old := version
	version = "v0.0.1"
	defer func() { version = old }()
	var gets atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gets.Add(1)
		handler(w, r)
	}))
	defer srv.Close()
	log, buf := testLog()
	u := &autoUpdater{dir: t.TempDir(), log: log, managed: true, allowHTTP: true, backoff: time.Millisecond}
	m := meshproto.UpdateAvailable{Type: meshproto.TypeUpdateAvailable, Version: "v0.0.2", URL: srv.URL + "/v0.0.2"}
	u.offer(m)
	first = gets.Load()
	u.offer(m)
	return first, gets.Load() - first, buf.String()
}

// A release that is there but doesn't verify is not downloaded again by
// this process, however often it is offered.
func TestOfferNotRetriedAfterBadSignature(t *testing.T) {
	first, second, logs := offerTwice(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("not a signature"))
	})
	if first == 0 || !strings.Contains(logs, "update failed; staying on this version") {
		t.Fatalf("the first offer wasn't refused (%d requests):\n%s", first, logs)
	}
	if second != 0 {
		t.Fatalf("a release with a bad signature was downloaded again (%d requests)", second)
	}
}
