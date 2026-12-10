package meshops

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"time"
)

// Telemetry push (repeater firmware 1.19): a client subscribes, and the
// repeater sends its telemetry on its own whenever a watched value has moved
// by more than the client's threshold, checked once a minute. A subscription
// lasts at most an hour and is kept in the repeater's memory only: subscribe
// again to renew it, and after the repeater restarts. The repeater measures
// change from its last push to that client, which a renewal doesn't reset;
// to a client it has never pushed to, it pushes at its next look.
//
// The node only hears a push from a repeater it has as a contact.
//
// Verified against MeshCore v1.19.0: simple_repeater/MyMesh.cpp
// (REQ_TYPE_SUBSCRIBE, the push in loop()) and companion_radio/MyMesh.cpp
// (CMD_SEND_BINARY_REQ, onContactResponse). Not run against a radio.

const (
	reqSubscribe   byte = 0x08
	reqUnsubscribe byte = 0x09
)

// MaxSubscription is the longest a repeater keeps a subscription
// (TELEM_SUBSCRIBE_MAX_SECS).
const MaxSubscription = time.Hour

// maxDeltaBytes is the repeater's room for thresholds (min_deltas[14]); it
// refuses fewer than 3 bytes.
const maxDeltaBytes = 14

// Delta is a threshold: the repeater pushes when the value on Channel of
// LPP type Type has moved by more than Value since its last push.
type Delta struct {
	Channel byte
	Type    byte
	Value   float64
}

// VoltageDelta watches the repeater's own voltage, in volts.
func VoltageDelta(volts float64) Delta {
	return Delta{Channel: telemChanSelf, Type: lppVoltage, Value: volts}
}

// TemperatureDelta watches the repeater's own temperature, in °C.
func TemperatureDelta(celsius float64) Delta {
	return Delta{Channel: telemChanSelf, Type: lppTemperature, Value: celsius}
}

// encode writes the threshold as an LPP entry.
func (d Delta) encode() ([]byte, error) {
	var raw float64
	switch d.Type {
	case lppVoltage:
		raw = d.Value * 100
	case lppTemperature:
		raw = d.Value * 10
	default:
		return nil, fmt.Errorf("meshops: no threshold encoding for LPP type %d", d.Type)
	}
	if !(raw >= 1 && raw <= math.MaxInt16) { // also refuses NaN
		return nil, fmt.Errorf("meshops: threshold %g out of range for LPP type %d", d.Value, d.Type)
	}
	return binary.BigEndian.AppendUint16([]byte{d.Channel, d.Type}, uint16(math.Round(raw))), nil
}

// Subscription is what to ask a repeater for.
type Subscription struct {
	// Tag comes back at the front of every push. A push doesn't say which
	// repeater sent it, so use a different tag for each: random bytes, not
	// zero (the companion would take a zero-tagged push for an answer to a
	// request it never made) and not a clock reading (the companion tags
	// its own requests with its clock, and Subscribe finds its answer by
	// that tag).
	Tag [4]byte
	// For is how long the subscription should last; zero, or more than
	// MaxSubscription, means MaxSubscription.
	For    time.Duration
	Deltas []Delta
}

// Granted is a repeater's answer to Subscribe.
type Granted struct {
	// For is how long the repeater will keep the subscription.
	For time.Duration
	// Scope is the region the repeater floods a push in when it has no
	// direct route back.
	Scope string
}

// ErrNotGranted means the repeater answered a subscribe request with no
// lifetime: it has no region to send pushes in (no default region, and the
// request didn't arrive in one), or it couldn't use the thresholds.
var ErrNotGranted = errors.New("the repeater didn't grant the subscription")

// binaryRequest sends a request to a contact and returns its response,
// without the tag.
func (s *Session) binaryRequest(ctx context.Context, pk, req []byte) ([]byte, error) {
	frame := append(append([]byte{cmdSendBinaryReq}, pk...), req...)
	f, err := s.meshExchange(ctx, frame, func(sent, f []byte) bool {
		// RESP_CODE_SENT: code, flood, tag(4), timeout(4). The response
		// carries the same tag.
		return len(sent) >= 6 && len(f) >= 6 && f[0] == pushBinaryResponse && bytes.Equal(f[2:6], sent[2:6])
	})
	if err != nil {
		return nil, err
	}
	return f[6:], nil
}

// Subscribe asks a repeater to push its telemetry. Log in first, with a
// read-only or admin password: a guest is not answered. It returns
// ErrNotGranted if the repeater answers with no lifetime, and ErrNoMeshReply
// if it doesn't answer, which is also what firmware before 1.19 does.
func (s *Session) Subscribe(ctx context.Context, pubkey string, sub Subscription) (Granted, error) {
	pk, err := decodePubkey(pubkey)
	if err != nil {
		return Granted{}, err
	}
	var deltas []byte
	for _, d := range sub.Deltas {
		b, err := d.encode()
		if err != nil {
			return Granted{}, err
		}
		deltas = append(deltas, b...)
	}
	if len(deltas) < 3 || len(deltas) > maxDeltaBytes {
		return Granted{}, fmt.Errorf("meshops: %d bytes of thresholds; a repeater takes 3 to %d", len(deltas), maxDeltaBytes)
	}
	if sub.Tag == ([4]byte{}) {
		return Granted{}, errors.New("meshops: a subscription needs a tag that isn't zero")
	}
	if sub.For <= 0 || sub.For > MaxSubscription {
		sub.For = MaxSubscription
	}
	secs := max(sub.For, time.Second) / time.Second
	// type, push tag(4), timeout secs(2), reserved, thresholds length, thresholds.
	req := append([]byte{reqSubscribe}, sub.Tag[:]...)
	req = binary.LittleEndian.AppendUint16(req, uint16(secs))
	req = append(req, 0, byte(len(deltas)))
	resp, err := s.binaryRequest(ctx, pk, append(req, deltas...))
	if err != nil {
		return Granted{}, err
	}
	// granted secs(2), reserved(2), scope name.
	if len(resp) < 4 {
		return Granted{}, ErrNotGranted
	}
	g := Granted{For: time.Duration(binary.LittleEndian.Uint16(resp)) * time.Second, Scope: cString(resp[4:])}
	if g.For == 0 {
		return Granted{}, ErrNotGranted
	}
	return g, nil
}

// Unsubscribe ends a subscription. The repeater forgets one by itself when
// it runs out, so this is for stopping early.
func (s *Session) Unsubscribe(ctx context.Context, pubkey string) error {
	pk, err := decodePubkey(pubkey)
	if err != nil {
		return err
	}
	_, err = s.binaryRequest(ctx, pk, []byte{reqUnsubscribe})
	return err
}

// PushReading is one telemetry push.
type PushReading struct {
	// At is the repeater's own clock when it sent the push; repeaters'
	// clocks are often wrong, so prefer the time it arrived.
	At time.Time
	Telemetry
}

// looksLikePush says whether b, a response minus its tag, is a telemetry
// push: a timestamp, then Cayenne LPP entries of known types that fill it
// exactly (but for zero padding), the repeater's own voltage among them. A
// status reply doesn't read as that: its signed fields aren't LPP types.
func looksLikePush(b []byte) bool {
	if len(b) < 4+4 {
		return false
	}
	voltage := false
	for b = b[4:]; len(b) > 0; {
		if len(bytes.TrimRight(b, "\x00")) == 0 {
			break
		}
		if len(b) < 2 {
			return false
		}
		n, ok := lppSize[b[1]]
		if !ok || len(b) < 2+n {
			return false
		}
		voltage = voltage || (b[0] == telemChanSelf && b[1] == lppVoltage)
		b = b[2+n:]
	}
	return voltage
}

// ParsePush reads a telemetry push: what follows the tag in the node's
// PUSH_CODE_BINARY_RESPONSE frame. It reports false if that isn't a
// timestamp and at least one value it knows.
func ParsePush(data []byte) (PushReading, bool) {
	if !looksLikePush(data) {
		return PushReading{}, false
	}
	return PushReading{At: time.Unix(int64(binary.LittleEndian.Uint32(data)), 0), Telemetry: ParseLPP(data[4:])}, true
}
