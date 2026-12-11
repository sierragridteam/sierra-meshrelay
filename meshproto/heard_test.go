package meshproto

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// rx builds a PushLogRxData frame around a raw packet.
func rx(snr4, rssi int8, raw ...byte) []byte {
	return append([]byte{PushLogRxData, byte(snr4), byte(rssi)}, raw...)
}

func hashOf(kind byte, extra []byte, payload []byte) string {
	h := sha256.New()
	h.Write([]byte{kind})
	h.Write(extra)
	h.Write(payload)
	return hex.EncodeToString(h.Sum(nil)[:8])
}

func TestParseHeardChannelFlood(t *testing.T) {
	payload := append([]byte{0xA1, 0x11, 0x22}, "SECRET text"...)
	// flood (1), group text (5): header 0b00_0101_01; two 1-byte hops.
	raw := append([]byte{0x15, 0x02, 0xAA, 0xBB}, payload...)
	p, ok := ParseHeard(rx(-18, -97, raw...))
	if !ok {
		t.Fatal("not parsed")
	}
	want := HeardPacket{Hash: hashOf(5, nil, payload), Route: RouteFlood, Kind: PayloadGroupText,
		Hops: 2, HashSize: 1, Path: "aabb", SNR: -4.5, RSSI: -97, Channel: "a1"}
	if !reflect.DeepEqual(p, want) {
		t.Fatalf("got %+v\nwant %+v", p, want)
	}
	// Nothing of the payload is in the record, as bytes or as hex.
	b, _ := json.Marshal(p)
	if s := string(b); strings.Contains(s, "SECRET") || strings.Contains(s, hex.EncodeToString([]byte("SECRET"))) ||
		strings.Contains(s, "1122") {
		t.Fatalf("payload in record: %s", s)
	}
}

func TestParseHeardSameHashOnEveryPath(t *testing.T) {
	payload := []byte{0x10, 0x20, 0x30, 0x40, 0x50}
	a, ok1 := ParseHeard(rx(20, -60, append([]byte{0x09, 0x00}, payload...)...))                                     // flood, text, no hops
	b, ok2 := ParseHeard(rx(4, -110, append([]byte{0x08, 1, 2, 3, 4, 0x42, 0xA0, 0xA1, 0xB0, 0xB1}, payload...)...)) // scoped, 2 hops of 2 bytes
	if !ok1 || !ok2 {
		t.Fatal("not parsed")
	}
	if a.Hash != b.Hash || a.Hash != hashOf(2, nil, payload) {
		t.Fatalf("hashes %s %s", a.Hash, b.Hash)
	}
	if a.Hops != 0 || a.Path != "" || a.HashSize != 0 || a.Scoped {
		t.Fatalf("a = %+v", a)
	}
	if b.Hops != 2 || b.HashSize != 2 || b.Path != "a0a1b0b1" || !b.Scoped || b.Route != RouteTransportFlood {
		t.Fatalf("b = %+v", b)
	}
	// A direct message says nothing of who it is from or to.
	if a.Channel != "" || b.Channel != "" {
		t.Fatal("a direct message has no channel")
	}
}

func TestParseHeardTraceHashesPathLength(t *testing.T) {
	payload := []byte{1, 2, 3, 4}
	p, ok := ParseHeard(rx(0, -80, append([]byte{0x26, 0x01, 0x7F}, payload...)...)) // direct (2), trace (9)
	if !ok || p.Hash != hashOf(9, []byte{1, 0}, payload) {
		t.Fatalf("%+v %v", p, ok)
	}
}

func TestParseHeardRefusesWhatItCannotRead(t *testing.T) {
	for name, f := range map[string][]byte{
		"another push":        {0x80, 0, 0, 0x15, 0, 1},
		"too short":           {PushLogRxData, 0, 0, 0x15},
		"no payload":          rx(0, 0, 0x15, 0x00),
		"path runs past":      rx(0, 0, 0x15, 0x03, 0xAA),
		"hash size 4":         rx(0, 0, 0x15, 0xC1, 1, 2, 3, 4, 9),
		"unknown version":     rx(0, 0, 0x55, 0x00, 9),
		"scoped, codes only":  rx(0, 0, 0x14, 1, 2, 3, 4),
		"empty":               {},
		"just the push's own": {PushLogRxData, 0, 0},
	} {
		if p, ok := ParseHeard(f); ok {
			t.Errorf("%s: parsed as %+v", name, p)
		}
	}
}

// A full message of the largest records stays under the control limit.
func TestHeardMessageFitsControlLimit(t *testing.T) {
	m := HeardMsg{Type: TypeHeard, From: 1765400000000, To: 1765400005000, Now: 1765400005000, Lost: 4096}
	for range MaxHeardPackets {
		m.Packets = append(m.Packets, HeardPacket{At: 1765400000000, Hash: "0123456789abcdef", Route: 3, Kind: 15,
			Hops: 63, HashSize: 1, Path: strings.Repeat("ab", 63), SNR: -12.25, RSSI: -120, Scoped: true, Channel: "a1"})
	}
	b, _ := json.Marshal(m)
	if len(b) > MaxControlBytes-512 {
		t.Fatalf("a full heard message is %d bytes", len(b))
	}
}
