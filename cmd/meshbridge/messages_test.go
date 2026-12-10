package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/sierragridteam/sierra-meshrelay/internal/control"
)

func TestLoadBridgeConfigExplainsAMissingBridge(t *testing.T) {
	path := filepath.Join(t.TempDir(), "meshbridge.toml")
	_, err := loadBridgeConfig(path)
	var nb *errNoBridge
	if !errors.As(err, &nb) {
		t.Fatalf("err = %v, want errNoBridge", err)
	}
	if !strings.Contains(err.Error(), "no bridge is set up on this computer") {
		t.Errorf("message = %q", err)
	}
}

func TestLoadBridgeConfigExplainsAnUnreadableConfig(t *testing.T) {
	if runtime.GOOS == "windows" || os.Geteuid() == 0 {
		t.Skip("needs Unix file modes and a non-root user")
	}
	path := filepath.Join(t.TempDir(), "meshbridge.toml")
	if err := os.WriteFile(path, []byte("gateway = \"x\"\n"), 0o000); err != nil {
		t.Fatal(err)
	}
	_, err := loadBridgeConfig(path)
	if err == nil || !strings.Contains(err.Error(), elevateHint) {
		t.Fatalf("err = %v, want the elevate hint", err)
	}
}

func TestIsConnRefused(t *testing.T) {
	for _, s := range []string{
		"dial tcp 127.0.0.1:8737: connect: connection refused",
		"dial tcp 127.0.0.1:8737: connectex: No connection could be made because the target machine actively refused it.",
	} {
		if !isConnRefused(errors.New(s)) {
			t.Errorf("isConnRefused(%q) = false", s)
		}
	}
	if isConnRefused(errors.New("i/o timeout")) {
		t.Error("a timeout isn't a refusal")
	}
}

// What status says of the reports must be true in every state.
func TestHeardLines(t *testing.T) {
	text := func(d control.StatusDoc) string { return strings.Join(heardLines(d), "\n") }
	if got := text(control.StatusDoc{MessageChannels: []string{"Public"}, MessagesAllowed: true}); got != "" {
		t.Fatalf("nothing is reported, so nothing is said: %q", got)
	}

	on := text(control.StatusDoc{SharesHeard: true, HeardSent: 12, MessagesAllowed: true, MessageChannels: []string{"Public", "#fire"}})
	for _, want := range []string{"12 so far", "share_heard = false", "text and sender name", "Public, #fire",
		"No other channel's messages and no direct messages", "share_messages = false"} {
		if !strings.Contains(on, want) {
			t.Errorf("with channels: missing %q in\n%s", want, on)
		}
	}
	if strings.Contains(on, "never their content") {
		t.Error("the old promise is no longer true with channels reported")
	}

	none := text(control.StatusDoc{SharesHeard: true, MessagesAllowed: true})
	if !strings.Contains(none, "none reported") || !strings.Contains(none, "share_messages = false") || strings.Contains(none, "text and sender name of") {
		t.Errorf("none asked:\n%s", none)
	}
	off := text(control.StatusDoc{SharesHeard: true})
	if !strings.Contains(off, "Channel messages: not reported") || strings.Contains(off, "are reported too") {
		t.Errorf("declined:\n%s", off)
	}
	refused := text(control.StatusDoc{SharesHeard: true, MessagesAllowed: true, MessageChannels: []string{"Public"},
		RefusedChannels: []string{"Family", "a\x1b[2Jb"}})
	if !strings.Contains(refused, `"Family"`) || !strings.Contains(refused, "aren't public") || strings.Contains(refused, "\x1b") {
		t.Errorf("refused:\n%s", refused)
	}
}
