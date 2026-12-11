package meshproto

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
)

// What a bridge can pass along while no client is attached (hello.listen,
// welcome.listen).
const (
	// ListenHeard: a record of each packet the node's radio receives, sent
	// in heard messages. Never the packet's payload, but for what
	// ListenMessages adds.
	ListenHeard = "heard"
	// ListenMessages (hello.listen only): this bridge will also put a public
	// channel's text messages in its heard records, for the channels the
	// relay names in welcome.heard_channels (heardmessage.go).
	ListenMessages = "messages"
	// ListenPushes: the node's PushBinaryResponse frames (answers that arrive
	// on their own, such as a repeater's telemetry push), forwarded as binary
	// messages while no client is attached.
	ListenPushes = "pushes"
)

// Companion pushes the bridge acts on while listening.
const (
	// PushLogRxData is PUSH_CODE_LOG_RX_DATA: snr*4 (int8), rssi (int8), then
	// the raw packet as received, before the firmware's duplicate check.
	PushLogRxData byte = 0x88
	// PushBinaryResponse is PUSH_CODE_BINARY_RESPONSE: a reserved byte, the
	// 4-byte tag, then the response.
	PushBinaryResponse byte = 0x8C
)

// MeshCore route types (packet header bits 0-1).
const (
	RouteTransportFlood  = 0
	RouteFlood           = 1
	RouteDirect          = 2
	RouteTransportDirect = 3
)

// MeshCore payload types (packet header bits 2-5) a heard record names.
const (
	PayloadTextMessage  = 0x02 // a direct message
	PayloadAdvert       = 0x04 // a node announcing itself
	PayloadGroupText    = 0x05 // a channel message
	PayloadGroupData    = 0x06
	PayloadTrace        = 0x09
	payloadVersionShift = 6
)

// MaxHeardPackets is the most records one heard message carries, which keeps
// it under MaxControlBytes whatever the records' paths.
const MaxHeardPackets = 24

// maxPathBytes is the firmware's MAX_PATH_SIZE.
const maxPathBytes = 64

// HeardPacket is one packet a node's radio received, reduced to what says
// how it travelled. Of the payload it holds only what is public: an advert,
// which a node sends in the clear to say who it is (Advert, and the key it
// announces in Sender), and, for the public channels the relay named and the
// host allows, a channel text message (Message). Both come with what lets
// whoever gets the record check them against Hash. Nothing of any other
// payload: no private channel's or direct message's text, and for a direct
// message no source or destination.
type HeardPacket struct {
	// At is when the bridge read it from the node, in Unix milliseconds by
	// the bridge's clock.
	At int64 `json:"t"`
	// Hash is the firmware's packet hash (16 hex characters): the same for
	// every copy of a packet, whatever path it took.
	Hash  string `json:"hash"`
	Route int    `json:"route"` // Route*
	Kind  int    `json:"kind"`  // payload type
	// Hops is the path's hop count as received and HashSize the bytes per
	// hop (1 to 3). For a flood these are the repeaters it came through; for
	// a direct packet, the route still ahead of it.
	Hops     int     `json:"hops"`
	HashSize int     `json:"hash_size,omitempty"`
	Path     string  `json:"path,omitempty"` // hex, Hops*HashSize bytes
	SNR      float64 `json:"snr"`            // dB
	RSSI     int     `json:"rssi"`           // dBm
	// Scoped says the packet carried transport codes (a region scope).
	Scoped bool `json:"scoped,omitempty"`
	// Channel is a channel packet's 1-byte channel hash (2 hex characters).
	Channel string `json:"channel,omitempty"`
	// Sender is, for an advert, the public key of the node it announces (64
	// hex characters), once the advert's signature has been checked. Empty
	// for every other packet. It is read from Advert, which proves it.
	Sender string `json:"sender,omitempty"`
	// Advert is, for such an advert, its whole payload as received: the
	// node's key, a timestamp, the signature and the app data (the node's
	// name and, if it gives one, its position), all of which the node sends
	// in the clear (base64 in JSON). With the record's hash it is the proof
	// of Sender (VerifyHeardAdvert).
	Advert []byte `json:"advert,omitempty"`
	// Message is a channel text message read on the bridge's machine: only
	// for a public channel the relay asked for (welcome.heard_channels), and
	// only if the host shares messages. Nil otherwise.
	Message *HeardMessage `json:"message,omitempty"`
}

// HeardMsg reports what a node's radio received over one stretch of
// listening (bridge → relay). An empty Packets with From < To means the
// bridge listened and heard nothing; a stretch no message covers means it
// wasn't listening. The relay answers each with a HeardAck, and the bridge
// sends a message again, unchanged but for Now, until it is acknowledged.
type HeardMsg struct {
	Type string `json:"type"`
	// Boot names one run of the bridge and Seq counts its messages from 1,
	// so the relay can tell a message sent again from a new one.
	Boot string `json:"boot"`
	Seq  uint64 `json:"seq"`
	// Node is the pubkey of the node that heard: the one connected over the
	// stretch, which may no longer be when the message is sent.
	Node string `json:"node"`
	// From and To bound the stretch, and Now is when the message was sent,
	// all in Unix milliseconds by a clock of the bridge's that never steps
	// (Now lets the relay correct for a wrong one).
	From int64 `json:"from"`
	To   int64 `json:"to"`
	Now  int64 `json:"now"`
	// Lost counts packets received in the stretch so far that aren't in any
	// message: the bridge's buffer was full.
	Lost    int           `json:"lost,omitempty"`
	Packets []HeardPacket `json:"packets,omitempty"`
}

// HeardAck acknowledges a HeardMsg (relay → bridge): the relay has it, or
// has decided it can't use it. Either way the bridge drops it.
type HeardAck struct {
	Type string `json:"type"`
	Seq  uint64 `json:"seq"`
}

// ParseHeard reduces a PushLogRxData frame to a HeardPacket (without At).
// It reports false for any other frame, a packet too short to be one, or a
// packet format version it doesn't know. It reads no message: for that, see
// HeardChannels.ParseHeard.
func ParseHeard(frame []byte) (HeardPacket, bool) {
	p, _, ok := parseHeard(frame)
	return p, ok
}

// parseHeard is ParseHeard, and gives the packet's payload too.
func parseHeard(frame []byte) (HeardPacket, []byte, bool) {
	var p HeardPacket
	if len(frame) < 3+2 || frame[0] != PushLogRxData {
		return p, nil, false
	}
	p.SNR = float64(int8(frame[1])) / 4
	p.RSSI = int(int8(frame[2]))
	raw := frame[3:]
	header := raw[0]
	if header>>payloadVersionShift != 0 {
		return p, nil, false
	}
	p.Route = int(header & 0x03)
	p.Kind = int(header >> 2 & 0x0F)
	i := 1
	if p.Route == RouteTransportFlood || p.Route == RouteTransportDirect {
		i += 4
		p.Scoped = true
	}
	if len(raw) <= i {
		return p, nil, false
	}
	pathLen := raw[i]
	i++
	p.Hops = int(pathLen & 0x3F)
	size := int(pathLen>>6) + 1
	if size > 3 || p.Hops*size > maxPathBytes || len(raw) < i+p.Hops*size {
		return p, nil, false
	}
	if p.Hops > 0 {
		p.HashSize = size
		p.Path = hex.EncodeToString(raw[i : i+p.Hops*size])
	}
	payload := raw[i+p.Hops*size:]
	if len(payload) == 0 {
		return p, nil, false
	}
	// Packet::calculatePacketHash: SHA-256 over the payload type, the path
	// length for a trace (as a uint16), and the payload; the first 8 bytes.
	h := sha256.New()
	h.Write([]byte{byte(p.Kind)})
	if p.Kind == PayloadTrace {
		var pl [2]byte
		binary.LittleEndian.PutUint16(pl[:], uint16(pathLen))
		h.Write(pl[:])
	}
	h.Write(payload)
	p.Hash = hex.EncodeToString(h.Sum(nil)[:8])
	if p.Kind == PayloadGroupText || p.Kind == PayloadGroupData {
		p.Channel = hex.EncodeToString(payload[:1])
	}
	if p.Kind == PayloadAdvert {
		if sender, ok := advertSender(payload); ok {
			p.Sender, p.Advert = hex.EncodeToString(sender[:]), bytes.Clone(payload)
		}
	}
	return p, payload, true
}
