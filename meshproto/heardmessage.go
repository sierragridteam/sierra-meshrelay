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
// A public channel is one whose key can be had without being given it: the
// firmware's built-in "Public" channel, whose key is published, or a hashtag
// channel, whose key is derived from its name, so that anyone who knows or
// can guess the name reads it. The relay names channels and never gives a
// key, so there is no way to ask for a channel that is not one of the two: a
// private channel's key is random, and no name leads to it. Direct messages
// are never read.
//
// A hashtag channel is public by that rule whatever its users take it for: a
// group that keeps a hashtag name to itself and treats it as private is read
// by anyone the name reaches, and by a bridge whose relay names it. The relay
// chooses the names; the bridge shows its host every one it was asked for.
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
	// SentAt is the message's own timestamp, by its sender's clock: whatever
	// that clock said, or the sender chose. The bridge reports it as it is;
	// the relay drops a message whose SentAt can't be right.
	SentAt time.Time `json:"sent_at"`
}

// PublicChannel returns the key of the public channel a name stands for:
// PublicChannelName, or a hashtag name. It reports false for any other name.
func PublicChannel(name string) ([ChannelKeySize]byte, bool) {
	if name == PublicChannelName {
		return PublicChannelKey, true
	}
	key, err := HashtagChannelKey(name)
	return key, err == nil && utf8.ValidString(name) && !strings.ContainsFunc(name, unseen)
}

// unseen says whether a rune is one a reader can't see for what it is: a
// control character (Unicode Cc), a format character (Cf: the marks that
// reverse text's direction, zero-width spaces and joiners) or a line or
// paragraph separator (Zl, Zp). A channel name with one could pass for
// another name; a message with one could dress up what shows it.
func unseen(r rune) bool { return unicode.In(r, unicode.Cc, unicode.Cf, unicode.Zl, unicode.Zp) }

type heardChannel struct {
	name string
	key  [ChannelKeySize]byte
	hash byte
}

// HeardChannels is the set of public channels whose messages a bridge reads.
// The zero value reads none.
type HeardChannels struct{ list []heardChannel }

// NewHeardChannels makes the set for the names a relay sent. It also returns
// the names it would not take: notPublic, those that aren't a public
// channel's, and pastLimit, public channels' names after the first
// MaxHeardChannels.
func NewHeardChannels(names []string) (c HeardChannels, notPublic, pastLimit []string) {
	for _, name := range names {
		key, ok := PublicChannel(name)
		switch {
		case !ok:
			notPublic = append(notPublic, name)
		case c.Has(name), slices.Contains(pastLimit, name):
		case len(c.list) >= MaxHeardChannels:
			pastLimit = append(pastLimit, name)
		default:
			c.list = append(c.list, heardChannel{name: name, key: key, hash: ChannelHash(key)})
		}
	}
	return c, notPublic, pastLimit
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
// bytes; characters a reader can't see for what they are are left out of
// both (printable).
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
// of the characters printable takes out. For the relay, which takes no
// bridge's word. It says nothing of SentAt, which the relay bounds by its
// own clock.
func (m *HeardMessage) Valid() bool {
	_, public := PublicChannel(m.Channel)
	ok := func(s string, most int) bool {
		return strings.TrimSpace(s) != "" && len(s) <= most && utf8.ValidString(s) && !strings.ContainsFunc(s, unseen)
	}
	return public && ok(m.Sender, MaxHeardSender) && ok(m.Text, MaxGroupText)
}

// printable is s without the characters a reader can't see for what they are
// (unseen: escape, bell, direction marks, zero-width spaces and the like). A
// tab, a line break of any kind or a paragraph separator becomes a space, so
// the words either side stay apart. Taking out a zero-width joiner splits an
// emoji made of several into its parts.
func printable(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\t' || r == '\n' || r == '\r' || unicode.In(r, unicode.Zl, unicode.Zp):
			return ' '
		case unseen(r):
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
// payload is long enough for an advert and its signature is the key's own.
// That is the firmware's own check before it takes an advert
// (Mesh::onRecvPacket), done the same way: the app data is what follows the
// signature, cut to maxAdvertData bytes, and the signature must hold over
// key, timestamp and that. So an advert the firmware takes names its sender
// here too, bytes after the app data or not, and one it drops names nobody.
// Without the check, anyone could have a record name a node that sent nothing.
func advertSender(payload []byte) string {
	if len(payload) < advertFixed {
		return ""
	}
	key, sig := payload[:ed25519.PublicKeySize], payload[ed25519.PublicKeySize+4:advertFixed]
	app := payload[advertFixed:min(len(payload), advertFixed+maxAdvertData)]
	signed := slices.Concat(payload[:ed25519.PublicKeySize+4], app)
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
