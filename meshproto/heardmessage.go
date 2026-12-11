package meshproto

import (
	"crypto/aes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"slices"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// What a heard record may say of a packet's payload, and nothing more:
//
//   - an advert: what a node sends in the clear, to every radio in range, to
//     announce itself (its key, and its name and position as app data);
//   - a text message on a public channel, for the channels the relay names.
//
// Both go in a form that whoever gets the record can check against the
// record's packet hash (VerifyHeardAdvert, VerifyHeardMessage), so that a
// record is no bridge's word for what a packet said.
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
	// Plain is the message as it was on the air, decrypted: a 4-byte
	// timestamp, a type byte, then "<sender>: <text>" up to, and without,
	// its first NUL (base64 in JSON). With Channel and the record's hash it
	// is the proof of the message (VerifyHeardMessage), and the fields below
	// are read from it: whoever doesn't trust the sender of a record checks
	// Plain and takes them from there.
	Plain []byte `json:"plain"`
	// Sender is the name the message gives for whoever sent it, cleaned of
	// what a reader can't see. Nothing proves it: a channel message is not
	// signed, and its author types any name.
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
// UTF-8, a name or text too long, a plaintext that doesn't give the packet
// back) gives the same record ParseHeard does.
func (c HeardChannels) ParseHeard(frame []byte) (HeardPacket, bool) {
	p, payload, ok := parseHeard(frame)
	if ok && p.Kind == PayloadGroupText {
		p.Message = c.message(payload, p.Hash)
	}
	return p, ok
}

// message reads a channel text packet's payload. Channels can share the
// 1-byte hash a packet carries, so each one with that hash is tried, and the
// MAC says which it is. The message is reported only if whoever gets the
// record can check it as VerifyHeardMessage does, which the bridge finds out
// by doing just that.
func (c HeardChannels) message(payload []byte, hash string) *HeardMessage {
	for _, ch := range c.list {
		if len(payload) == 0 || ch.hash != payload[0] {
			continue
		}
		plain, ok := openGroup(ch.key, payload)
		if !ok {
			continue
		}
		// The MAC held, so the packet is this channel's, readable or not.
		if m, ok := verifyHeardMessage(ch.name, ch.key, trimGroupPlain(plain), hash); ok {
			return &m
		}
		return nil
	}
	return nil
}

// groupPlainHeader is a channel text message's timestamp and type byte.
const groupPlainHeader = 5

// MaxGroupPlain is the most plaintext a channel packet holds: what is left
// of the firmware's MAX_PACKET_PAYLOAD (184) after the channel hash and the
// MAC, in whole cipher blocks.
const MaxGroupPlain = (184 - 1 - groupMACSize) / aes.BlockSize * aes.BlockSize

// trimGroupPlain is a decrypted channel text message up to, and without, the
// first NUL of its text: the form HeardMessage.Plain has. (The timestamp and
// type may hold zero bytes of their own.)
func trimGroupPlain(plain []byte) []byte {
	if len(plain) > groupPlainHeader {
		if i := slices.Index(plain[groupPlainHeader:], 0); i >= 0 {
			return plain[:groupPlainHeader+i]
		}
	}
	return plain
}

// VerifyHeardMessage checks a heard record's message against the record's
// packet hash, and reads it. channel is the public channel's name, plain the
// record's message.plain and hash the record's hash (16 hex characters).
//
// It encrypts plain with the channel's key as a node would to send it
// (zero-padded to whole blocks, AES-128 each block alone, the 2-byte MAC and
// the channel hash in front) and takes the firmware's hash of the channel
// text packet with that payload (Packet::calculatePacketHash: SHA-256 over
// the payload type and the payload, 8 bytes). If that is the record's hash,
// plain is taken as what the packet with that hash says, and the sender
// name, text and timestamp returned are read from plain and from nothing
// else, cleaned of what a reader can't see (printable). Whoever reads plain
// for themselves must clean it the same way, or use what this returns.
//
// How strong that is: as strong as the firmware's 8-byte packet hash, which
// is also all a node goes by to tell a packet it has seen from a new one. To
// pass other words off under the hash of one given packet takes about 2^64
// tries; under any one of N packets already heard, about 2^64/N; and whoever
// writes both texts can find two that share a hash in about 2^32 tries, and
// send one while a bridge of theirs reports the other. So two records with
// one hash agree unless someone spent that work, and a consumer that needs
// more than that compares Plain across the gateways that reported the hash.
// The relay does not.
//
// What it can't tell at any strength is whether the packet was ever on the
// air: the channel's key is public, so anyone can make a packet, and its
// hash, for any text under any name. That takes no more than sending it
// would have.
//
// A sender may pad past the block the text ends in, with zeros, so every
// length up to the largest packet is tried. Anything but zeros after the
// text's first NUL can't be given back from plain: such a packet is one the
// firmware reads but no record reports a message for.
func VerifyHeardMessage(channel string, plain []byte, hash string) (HeardMessage, bool) {
	key, ok := PublicChannel(channel)
	if !ok {
		return HeardMessage{}, false
	}
	return verifyHeardMessage(channel, key, plain, hash)
}

func verifyHeardMessage(channel string, key [ChannelKeySize]byte, plain []byte, hash string) (HeardMessage, bool) {
	if len(plain) < groupPlainHeader || len(plain) > MaxGroupPlain || len(trimGroupPlain(plain)) != len(plain) {
		return HeardMessage{}, false
	}
	sentAt, sender, text, ok := groupText(plain)
	if !ok {
		return HeardMessage{}, false
	}
	for size := (len(plain) + aes.BlockSize - 1) / aes.BlockSize * aes.BlockSize; size <= MaxGroupPlain; size += aes.BlockSize {
		padded := make([]byte, size)
		copy(padded, plain)
		if PacketHash(PayloadGroupText, sealGroup(key, padded)) == hash {
			return HeardMessage{Channel: channel, Plain: slices.Clone(plain), Sender: sender, Text: text, SentAt: sentAt}, true
		}
	}
	return HeardMessage{}, false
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

// MaxPacketPayload is the firmware's MAX_PACKET_PAYLOAD: the most a packet's
// payload, and so HeardPacket.Advert, can be.
const MaxPacketPayload = 184

// advertSender is the public key an advert announces: false unless the
// payload is an advert's size and its signature is the key's own over the
// key, the timestamp and the app data, which is what the firmware checks
// before it takes an advert (Mesh::onRecvPacket).
//
// It is stricter than the firmware in one thing. The firmware cuts app data
// to maxAdvertData bytes before it checks the signature, so it takes an
// advert with more bytes after them, bytes no signature covers. Anyone could
// add such bytes to a node's true advert and so mint any number of packets,
// each with its own hash, all "by" that node. A payload longer than the
// fixed part and maxAdvertData bytes of app data therefore names nobody. No
// advert the firmware sends is that long (Mesh::createAdvert refuses more
// app data).
func advertSender(payload []byte) (sender [ed25519.PublicKeySize]byte, ok bool) {
	if len(payload) < advertFixed || len(payload) > advertFixed+maxAdvertData {
		return sender, false
	}
	key, sig := payload[:ed25519.PublicKeySize], payload[ed25519.PublicKeySize+4:advertFixed]
	signed := slices.Concat(payload[:ed25519.PublicKeySize+4], payload[advertFixed:])
	if !ed25519.Verify(key, signed, sig) {
		return sender, false
	}
	return [ed25519.PublicKeySize]byte(key), true
}

// VerifyHeardAdvert checks a heard record's advert against the record's
// packet hash, and returns the public key of the node it announces. payload
// is the record's advert, the whole payload of the advert packet (100 to 132
// bytes), and hash the record's hash (16 hex characters).
//
// Two things must hold. The firmware's hash of an advert packet with this
// payload is the record's: this advert is, as far as an 8-byte hash can say,
// the packet the record is of. And the advert's Ed25519 signature is that
// key's, over the key, the timestamp and all of the app data: only the key's
// holder made this advert, every byte of it. The signature is what the claim
// rests on, and it is as strong as Ed25519. The hash only ties the advert to
// the record, with the strength VerifyHeardMessage describes; since every
// byte of an accepted payload is signed, the only payloads anyone can try
// under a given hash are adverts the node itself signed.
//
// An advert can be replayed by anyone who heard it; it can't be made by
// anyone but the node.
func VerifyHeardAdvert(payload []byte, hash string) (sender [ed25519.PublicKeySize]byte, ok bool) {
	if len(payload) > advertFixed+maxAdvertData || PacketHash(PayloadAdvert, payload) != hash { // the cheap check first
		return sender, false
	}
	return advertSender(payload)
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
