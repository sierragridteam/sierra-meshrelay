package meshproto

import (
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// What a heard record may say of a packet's payload, and nothing more:
//
//   - an advert's sender: the public key the advert itself announces, in the
//     clear, to every radio in range;
//   - a text message on a public channel, for the channels the relay names.
//
// A public channel is one whose key anyone has: the firmware's built-in
// "Public" channel, whose key is published, or a hashtag channel, whose key
// is derived from its name. The relay names channels and never gives a key,
// so there is no way to ask for a channel that is not one of the two: a
// private channel's key is random, and no name leads to it. Direct messages
// are never read.
//
// Read from MeshCore companion-v1.19.0, not tried on a radio:
// Mesh::onRecvPacket (PAYLOAD_TYPE_GRP_TXT, PAYLOAD_TYPE_ADVERT),
// Utils::MACThenDecrypt, BaseChatMesh::onGroupDataRecv and sendGroupMessage,
// and examples/companion_radio/MyMesh.cpp (PUBLIC_GROUP_PSK).

// PublicChannelName names the firmware's built-in public channel in
// welcome.heard_channels and HeardMessage.Channel.
const PublicChannelName = "Public"

const (
	// MaxHeardChannels is the most channels a relay may name.
	MaxHeardChannels = 16
	// MaxHeardSender is the longest sender name a HeardMessage carries, in
	// bytes. (A node's name is at most 31.)
	MaxHeardSender = 64
)

// HeardMessage is a text message heard on a public channel.
type HeardMessage struct {
	// Channel is the channel's name as the relay asked for it: "Public" or
	// a hashtag name.
	Channel string `json:"channel"`
	// Sender is the name the message gives for whoever sent it. Nothing
	// proves it: a channel message is not signed.
	Sender string `json:"sender"`
	Text   string `json:"text"`
	// SentAt is the message's own timestamp, by its sender's clock.
	SentAt time.Time `json:"sent_at"`
}

// PublicChannel returns the key of the public channel a name stands for:
// PublicChannelName, or a hashtag name. It reports false for any other name.
func PublicChannel(name string) ([ChannelKeySize]byte, bool) {
	if name == PublicChannelName {
		return PublicChannelKey, true
	}
	key, err := HashtagChannelKey(name)
	return key, err == nil && utf8.ValidString(name) && !strings.ContainsFunc(name, unicode.IsControl)
}

type heardChannel struct {
	name string
	key  [ChannelKeySize]byte
	hash byte
}

// HeardChannels is the set of public channels whose messages a bridge reads.
// The zero value reads none.
type HeardChannels struct{ list []heardChannel }

// NewHeardChannels makes the set for the names a relay sent. It also returns
// the names it would not take: not a public channel's, or more than
// MaxHeardChannels.
func NewHeardChannels(names []string) (HeardChannels, []string) {
	var c HeardChannels
	var refused []string
	for _, name := range names {
		key, ok := PublicChannel(name)
		switch {
		case c.Has(name):
		case !ok, len(c.list) >= MaxHeardChannels:
			refused = append(refused, name)
		default:
			c.list = append(c.list, heardChannel{name: name, key: key, hash: ChannelHash(key)})
		}
	}
	return c, refused
}

// Names lists the channels, in the order given.
func (c HeardChannels) Names() []string {
	var names []string
	for _, ch := range c.list {
		names = append(names, ch.name)
	}
	return names
}

// Has says whether name is one of the channels.
func (c HeardChannels) Has(name string) bool {
	return slices.ContainsFunc(c.list, func(ch heardChannel) bool { return ch.name == name })
}

// ParseHeard is ParseHeard, and reads the message of a channel text packet
// that is one of these channels'. A packet it can't read as one (another
// channel's, a wrong MAC, anything but a plain text message, text that isn't
// UTF-8, a name or text too long) gives the same record ParseHeard does.
func (c HeardChannels) ParseHeard(frame []byte) (HeardPacket, bool) {
	p, payload, ok := parseHeard(frame)
	if ok && p.Kind == PayloadGroupText {
		p.Message = c.message(payload)
	}
	return p, ok
}

// message reads a channel text packet's payload. Channels can share the
// 1-byte hash a packet carries, so each one with that hash is tried, and the
// MAC says which it is.
func (c HeardChannels) message(payload []byte) *HeardMessage {
	for _, ch := range c.list {
		if len(payload) == 0 || ch.hash != payload[0] {
			continue
		}
		plain, ok := openGroup(ch.key, payload)
		if !ok {
			continue
		}
		// The MAC held, so the packet is this channel's, readable or not.
		sentAt, sender, text, ok := groupText(plain)
		if !ok {
			return nil
		}
		return &HeardMessage{Channel: ch.name, Sender: sender, Text: text, SentAt: sentAt}
	}
	return nil
}

// groupText reads a channel text message's plaintext as the firmware does
// (BaseChatMesh::onGroupDataRecv): a 4-byte timestamp, a byte whose upper six
// bits are the text type, then "<sender>: <text>" up to the first NUL (the
// rest is padding). Only a plain text message (TXT_TYPE_PLAIN) is read. The
// name and the text must be UTF-8 and within MaxHeardSender and MaxGroupText
// bytes; control characters are left out of both (printable).
func groupText(plain []byte) (sentAt time.Time, sender, text string, ok bool) {
	if len(plain) < 5 || plain[4]>>2 != 0 {
		return
	}
	msg := plain[5:]
	if i := slices.Index(msg, 0); i >= 0 {
		msg = msg[:i]
	}
	sender, text, found := strings.Cut(string(msg), ": ")
	if !found || !utf8.ValidString(sender) || !utf8.ValidString(text) ||
		len(sender) > MaxHeardSender || len(text) > MaxGroupText {
		return
	}
	sender, text = printable(sender), printable(text)
	if strings.TrimSpace(sender) == "" || strings.TrimSpace(text) == "" {
		return
	}
	return time.Unix(int64(binary.LittleEndian.Uint32(plain)), 0).UTC(), sender, text, true
}

// Valid says whether m is a message a bridge may report: a public channel's
// name, and a sender and a text that are UTF-8, within their sizes and free
// of control characters. For the relay, which takes no bridge's word.
func (m *HeardMessage) Valid() bool {
	_, public := PublicChannel(m.Channel)
	ok := func(s string, most int) bool {
		return strings.TrimSpace(s) != "" && len(s) <= most && utf8.ValidString(s) && !strings.ContainsFunc(s, unicode.IsControl)
	}
	return public && ok(m.Sender, MaxHeardSender) && ok(m.Text, MaxGroupText)
}

// printable is s without its control characters (Unicode Cc: escape, bell
// and the like). A tab, a newline or a carriage return becomes a space, so
// the words either side stay apart.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\t' || r == '\n' || r == '\r':
			return ' '
		case unicode.IsControl(r):
			return -1
		}
		return r
	}, s)
}

// An advert's payload (Mesh::createAdvert): the node's public key, a 4-byte
// timestamp, the signature over key, timestamp and app data, then the app
// data (at most MAX_ADVERT_DATA_SIZE bytes).
const (
	advertFixed   = ed25519.PublicKeySize + 4 + ed25519.SignatureSize
	maxAdvertData = 32
)

// advertSender is the public key an advert announces, in hex: "" unless the
// payload has an advert's length and its signature is the key's own, which is
// what the firmware checks before it takes an advert (Mesh::onRecvPacket).
// Without the check, anyone could have a record name a node that sent nothing.
func advertSender(payload []byte) string {
	if len(payload) < advertFixed || len(payload) > advertFixed+maxAdvertData {
		return ""
	}
	key, sig := payload[:ed25519.PublicKeySize], payload[ed25519.PublicKeySize+4:advertFixed]
	signed := slices.Concat(payload[:ed25519.PublicKeySize+4], payload[advertFixed:])
	if !ed25519.Verify(key, signed, sig) {
		return ""
	}
	return hex.EncodeToString(key)
}

// AdvertPayload is the payload of the advert a node with this key sends
// (for tests and simulators).
func AdvertPayload(key ed25519.PrivateKey, timestamp uint32, appData []byte) []byte {
	p := binary.LittleEndian.AppendUint32(slices.Clone([]byte(key.Public().(ed25519.PublicKey))), timestamp)
	sig := ed25519.Sign(key, slices.Concat(p, appData))
	return slices.Concat(p, sig, appData)
}

// HeardFit is how many of packets, from the first, one heard message can
// carry: at most MaxHeardPackets, and fewer when they hold messages, so that
// the whole stays under MaxControlBytes. It is at least 1 for any packets.
func HeardFit(packets []HeardPacket) int {
	const room = MaxControlBytes - 512 // the rest is the message's own fields
	size := 0
	for i, p := range packets {
		if i == MaxHeardPackets {
			return i
		}
		b, _ := json.Marshal(p)
		if size += len(b) + 1; size > room && i > 0 {
			return i
		}
	}
	return len(packets)
}
