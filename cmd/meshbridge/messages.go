package main

import (
	"errors"
	"fmt"
	"io/fs"
	"strings"

	"github.com/sierragridteam/sierra-meshrelay/internal/admin"
	"github.com/sierragridteam/sierra-meshrelay/internal/config"
	"github.com/sierragridteam/sierra-meshrelay/internal/control"
	"github.com/sierragridteam/sierra-meshrelay/meshproto"
)

// heardLines is what status says of what this bridge reports to SIERRA, on
// its own, about the packets its node hears. It must stay true to the letter:
// it is how a host knows what leaves their computer, and how to stop it.
func heardLines(d control.StatusDoc) []string {
	if !d.SharesHeard {
		return nil
	}
	const pad = "                 "
	lines := []string{
		fmt.Sprintf("  Heard packets: reported to SIERRA (%d so far): how each packet the radio hears travelled, and the adverts", d.HeardSent),
		pad + "nodes send to announce themselves, whole (key, timestamp, signature, name, position; sent unencrypted). Never who a direct message",
		pad + "is from or to. To stop: share_heard = false under [host]",
	}
	refused := len(d.RefusedChannels) + d.RefusedMore + d.ChannelsPastLimit
	switch {
	case len(d.MessageChannels) > 0:
		lines = append(lines,
			"  Channel messages: messages on these public channels are reported too, as sent (sender name, text, timestamp; the raw bytes):",
			pad+quoted(d.MessageChannels),
			pad+"SIERRA chose these names. A hashtag channel is read by anyone who knows or can guess its name.",
			pad+"No other channel's messages and no direct messages are reported. To stop: share_messages = false under [host]")
	case !d.MessagesAllowed:
		lines = append(lines, "  Channel messages: not reported. No message's text or sender name is.")
	case refused > 0:
		lines = append(lines, "  Channel messages: none reported: SIERRA's relay asked only for channels this bridge doesn't report.",
			pad+"To make sure none ever is: share_messages = false under [host]")
	default:
		lines = append(lines, "  Channel messages: none reported (SIERRA asks for none). To make sure none ever is: share_messages = false under [host]")
	}
	if n := len(d.RefusedChannels) + d.RefusedMore; n > 0 {
		names := quoted(d.RefusedChannels)
		if d.RefusedMore > 0 {
			names += fmt.Sprintf(" and %d more", d.RefusedMore)
		}
		lines = append(lines, pad+"Not reported, though SIERRA's relay asked, as these aren't public channels' names: "+names)
	}
	if d.ChannelsPastLimit > 0 {
		lines = append(lines, fmt.Sprintf("%sNot reported, though SIERRA's relay asked: %d more public channel(s), past the limit of %d.",
			pad, d.ChannelsPastLimit, meshproto.MaxHeardChannels))
	}
	return append(lines,
		pad+"This is what the bridge reports by itself, whether or not the node is in use. While a SIERRA client is using",
		pad+"the node, that client gets everything the node sends it, as before.")
}

// quoted lists names in quotes, with every character outside plain ASCII
// written as an escape: a name made to look like another shows for what it is.
func quoted(names []string) string {
	q := make([]string, len(names))
	for i, name := range names {
		q[i] = fmt.Sprintf("%+q", name)
	}
	return strings.Join(q, ", ")
}

// errNoBridge says there is no bridge config at the path a command was
// given: usually because it was run on a computer that isn't the bridge's.
type errNoBridge struct{ path string }

func (e *errNoBridge) Error() string {
	return fmt.Sprintf("no bridge is set up on this computer (no config at %s).\n"+
		"This command acts as the bridge, so run it on the bridge's computer, or pass -config.\n"+
		"To pair this computer as a bridge: %s", e.path, setupHint)
}

// loadBridgeConfig loads this computer's bridge config for a command that
// acts as the bridge, explaining the two common failures: no bridge here,
// and a config only root (an administrator) can read.
func loadBridgeConfig(path string) (config.Config, error) {
	cfg, err := config.Load(path)
	switch {
	case err == nil:
		return cfg, nil
	case errors.Is(err, fs.ErrNotExist):
		return cfg, &errNoBridge{path}
	case errors.Is(err, fs.ErrPermission):
		return cfg, fmt.Errorf("can't read the bridge's config %s: %s", path, elevateHint)
	}
	return cfg, err
}

// isConnRefused reports whether err is a refused TCP connection. Windows
// words it differently ("actively refused"), so match both.
func isConnRefused(err error) bool {
	s := err.Error()
	return strings.Contains(s, "connection refused") || strings.Contains(s, "actively refused")
}

// isUnauthorized reports whether the relay rejected the token (HTTP 401).
func isUnauthorized(err error) bool {
	var ae *admin.APIError
	return errors.As(err, &ae) && ae.Status == 401
}
