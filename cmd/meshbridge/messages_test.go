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
	has := func(t *testing.T, got string, wants ...string) {
		t.Helper()
		for _, want := range wants {
			if !strings.Contains(got, want) {
				t.Errorf("missing %q in\n%s", want, got)
			}
		}
	}
	hasNot := func(t *testing.T, got string, nots ...string) {
		t.Helper()
		for _, not := range nots {
			if strings.Contains(got, not) {
				t.Errorf("%q in\n%s", not, got)
			}
		}
	}
	if got := text(control.StatusDoc{MessageChannels: []string{"Public"}, MessagesAllowed: true}); got != "" {
		t.Fatalf("nothing is reported, so nothing is said: %q", got)
	}
	// Whatever the state: it is about the bridge's own reports, not a lease.
	const lease = "While a SIERRA client is using"

	on := text(control.StatusDoc{SharesHeard: true, HeardSent: 12, MessagesAllowed: true, MessageChannels: []string{"Public", "#fire"}})
	has(t, on, "12 so far", "share_heard = false", "as sent (sender name, text, timestamp; the raw bytes)", "key, timestamp, signature, name, position", `"Public", "#fire"`,
		"SIERRA chose these names", "anyone who knows or can guess its name",
		"No other channel's messages and no direct messages are reported", "share_messages = false", lease)
	hasNot(t, on, "never their content", "anyone with a radio", "Not reported, though")

	none := text(control.StatusDoc{SharesHeard: true, MessagesAllowed: true})
	has(t, none, "none reported (SIERRA asks for none)", "share_messages = false", lease)
	hasNot(t, none, "are reported too", "Not reported, though")

	off := text(control.StatusDoc{SharesHeard: true})
	has(t, off, "Channel messages: not reported", lease)
	hasNot(t, off, "are reported too", "asks for none")

	// Asked only for what it won't report: never "asks for none" and then "asked".
	only := text(control.StatusDoc{SharesHeard: true, MessagesAllowed: true, RefusedChannels: []string{"Family"}})
	has(t, only, "none reported: SIERRA's relay asked only for channels this bridge doesn't report", `"Family"`, "aren't public channels' names")
	hasNot(t, only, "asks for none", "past the limit")

	// Not public and past the limit are different things, and both are counted.
	refused := text(control.StatusDoc{SharesHeard: true, MessagesAllowed: true, MessageChannels: []string{"Public"},
		RefusedChannels: []string{"Family", "a\x1b[2Jb"}, RefusedMore: 3, ChannelsPastLimit: 2})
	has(t, refused, `aren't public channels' names: "Family", "a\x1b[2Jb" and 3 more`, "2 more public channel(s), past the limit of 16")
	hasNot(t, refused, "\x1b")
	past := text(control.StatusDoc{SharesHeard: true, MessagesAllowed: true, MessageChannels: []string{"Public"}, ChannelsPastLimit: 1})
	has(t, past, "past the limit of 16")
	hasNot(t, past, "aren't public")

	// A name made to look like another shows for what it is.
	odd := text(control.StatusDoc{SharesHeard: true, MessagesAllowed: true, MessageChannels: []string{"#caf\u00e9"},
		RefusedChannels: []string{"#fire\u202e", "#fi\u200bre", "#a\u2028b"}})
	has(t, odd, `"#caf\u00e9"`, `"#fire\u202e"`, `"#fi\u200bre"`, `"#a\u2028b"`)
	hasNot(t, odd, "\u202e", "\u200b", "\u2028", "\u00e9")
}
