package relay

import (
	"bytes"
	"net/http"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// prefab sends clients a generic message for an error with a server-fault
// code or no code. These are the answers of that kind whose own wording an
// admin or a host needs, driven through the API the way the CLI reaches them.

// refusingBridge connects gw's bridge with a node that answers every
// companion command with RESP_CODE_ERR code.
func (h *harness) refusingBridge(gw, token, pubkey string, code byte) {
	h.t.Helper()
	ws, _, err := h.dial("/"+gw+"/dial", token, BridgeSubprotocol)
	require.NoError(h.t, err)
	require.NoError(h.t, ws.WriteJSON(hello(gw, pubkey)))
	var welcome map[string]any
	require.NoError(h.t, ws.ReadJSON(&welcome))
	go func() {
		for {
			kind, _, err := ws.ReadMessage()
			if err != nil {
				return
			}
			if kind == websocket.BinaryMessage {
				_ = ws.WriteMessage(websocket.BinaryMessage, []byte{1, code})
			}
		}
	}()
	h.t.Cleanup(func() { ws.Close() })
}

func (h *harness) waitOnline(gw string) {
	h.t.Helper()
	require.Eventually(h.t, func() bool {
		_, out := h.api("GET", "/gateways/"+gw, h.admin, nil)
		on, _ := out["online"].(bool)
		return on
	}, 5*time.Second, 10*time.Millisecond)
}

func TestNodeRefusalReachesTheCaller(t *testing.T) {
	h := newHarness(t, Config{SecretKey: bytes.Repeat([]byte{7}, 32)})
	tok := h.createGateway("gw-a")
	h.refusingBridge("gw-a", tok, pubkeyA, 1)
	h.waitOnline("gw-a")

	const want = "the node refused the command (error 1)"
	code, out := h.api("POST", "/repeaters", h.admin, map[string]any{"pubkey": pubkeyB, "password": "pw", "gateway": "gw-a"})
	assert.Equal(t, http.StatusInternalServerError, code, out)
	assert.Equal(t, want, out["message"], "an admin sharing a repeater")
	code, out = h.api("GET", "/gateway/repeaters/nearby", tok, nil)
	assert.Equal(t, http.StatusInternalServerError, code, out)
	assert.Equal(t, want, out["message"], "a host listing what its node hears")
}

func TestNoSecretKeyIsSaid(t *testing.T) {
	h := newHarness(t, Config{})
	h.createGateway("gw-a")
	code, out := h.api("POST", "/repeaters", h.admin, map[string]any{"pubkey": pubkeyB, "password": "pw", "gateway": "gw-a"})
	assert.Equal(t, http.StatusServiceUnavailable, code, out)
	assert.Equal(t, ErrNoSecretKey.Error(), out["message"])
}

func TestFailedRepairIsSaid(t *testing.T) {
	var flaky *flakyStore
	h := newHarnessWith(t, Config{}, t.TempDir()+"/relay.db", func(s Storage) Storage {
		flaky = &flakyStore{Storage: s}
		return flaky
	})
	h.createGateway("gw-a")
	h.hostToken("gw-a", "jay")
	code, started := h.api("POST", "/pair/start", "", map[string]any{
		"host_label": "pc", "node": map[string]any{"state": "connected", "pubkey": pubkeyA, "name": "n"},
	})
	require.Equal(t, http.StatusOK, code, started)
	userCode, _ := started["user_code"].(string)
	require.NotEmpty(t, userCode)

	flaky.failDelete.Store(true)
	code, out := h.api("POST", "/pairings/"+userCode+"/approve", h.admin, map[string]any{"gateway": "gw-a", "repair": true})
	assert.Equal(t, http.StatusInternalServerError, code, out)
	msg, _ := out["message"].(string)
	assert.Contains(t, msg, "it was not re-paired", "the admin is told nothing changed")
	assert.NotContains(t, msg, "store unavailable", "the store's own error stays in the log")
}
