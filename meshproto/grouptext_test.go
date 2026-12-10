package meshproto

import (
	"encoding/hex"
	"strings"
	"testing"
)

// The hashtag key vector is MeshCore's own (docs/companion_protocol.md,
// "Channel Types"). The payloads and hashes were worked out apart from this
// package, with OpenSSL (AES-128-ECB, no padding) and Python's hashlib and
// hmac, following the firmware source named in grouptext.go.
func TestHashtagChannelKey(t *testing.T) {
	key, err := HashtagChannelKey("#test")
	if err != nil || hex.EncodeToString(key[:]) != "9cd8fcf22a47333b591d96a2b848b73f" {
		t.Fatalf("#test: %x %v", key, err)
	}
	if ChannelHash(key) != 0xd9 {
		t.Fatalf("channel hash %02x", ChannelHash(key))
	}
	for _, bad := range []string{"", "#", "test", "#two words", "#" + strings.Repeat("a", 31)} {
		if _, err := HashtagChannelKey(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestGroupTextPayloadAndHash(t *testing.T) {
	for _, c := range []struct {
		channel      string
		ts           uint32
		sender, text string
		payload      string
		hash         string
	}{
		{"#sierra-test", 1765400000, "Cabin Node", "sierra check 7f3a9c21",
			"a7505b18780d712bef6466e1decc3afea5694230bcbc53789f97d3751d8c6c4cce920052cd71795166e1c4802c083d13832d46", "d8a02454762c254b"},
		{"#test", 1234567890, "user123", "Hello",
			"d9de22c462106a5e3d6b7361e6a7b0074cad4adddd107d4d90b994d08f6f010f540f48", "53bd65c23eb41ecd"},
		// 17 bytes of plaintext: a second, zero-padded block.
		{"#test", 1700000000, "ab", "12345678",
			"d9f498c301583768d1adf94ab9d98aa92129142b1da62195dfd474d055da00b23356f7", "45024eb51799bc7d"},
		// Exactly one block: nothing is padded.
		{"#test", 1700000000, "ab", "1234567", "d91869c301583768d1adf94ab9d98aa9212914", "8383e99ce8f66541"},
	} {
		key, err := HashtagChannelKey(c.channel)
		if err != nil {
			t.Fatal(err)
		}
		p, err := GroupTextPayload(key, c.ts, c.sender, c.text)
		if err != nil || hex.EncodeToString(p) != c.payload {
			t.Errorf("%s %q: payload %x %v", c.channel, c.text, p, err)
		}
		h, err := GroupTextHash(key, c.ts, c.sender, c.text)
		if err != nil || h != c.hash {
			t.Errorf("%s %q: hash %s %v", c.channel, c.text, h, err)
		}
		// A radio that receives the packet reports the same hash.
		frame := append([]byte{PushLogRxData, 0x10, 0xB0}, FloodPacket(PayloadGroupText, p)...)
		heard, ok := ParseHeard(frame)
		if !ok || heard.Hash != c.hash || heard.Kind != PayloadGroupText || heard.Hops != 0 ||
			heard.Channel != hex.EncodeToString(p[:1]) {
			t.Errorf("%s %q: heard %+v %v", c.channel, c.text, heard, ok)
		}
		// And so does one that hears it two hops on: the path isn't hashed.
		relayed := append([]byte{PushLogRxData, 0x10, 0xB0, byte(PayloadGroupText<<2) | RouteFlood, 2, 0xAA, 0xBB}, p...)
		if heard, ok := ParseHeard(relayed); !ok || heard.Hash != c.hash || heard.Hops != 2 {
			t.Errorf("%s %q: relayed %+v %v", c.channel, c.text, heard, ok)
		}
	}
}

func TestGroupTextRefusesWhatTheFirmwareWouldChange(t *testing.T) {
	key, _ := HashtagChannelKey("#test")
	if _, err := GroupTextPayload(key, 1, "", "x"); err == nil {
		t.Error("no sender accepted")
	}
	if _, err := GroupTextPayload(key, 1, "a", "nul\x00"); err == nil {
		t.Error("a NUL accepted")
	}
	long := strings.Repeat("x", MaxGroupText-len("node: "))
	if _, err := GroupTextPayload(key, 1, "node", long); err != nil {
		t.Errorf("160 bytes refused: %v", err)
	}
	if _, err := GroupTextPayload(key, 1, "node", long+"x"); err == nil {
		t.Error("161 bytes accepted: the firmware would cut it")
	}
}
