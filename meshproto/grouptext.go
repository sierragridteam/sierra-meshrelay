package meshproto

import (
	"crypto/aes"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"strings"
)

// A channel text message as MeshCore puts it on the air, so that whoever
// asked a node to send one can name the packet: the hash computed here is the
// one every radio that receives it reports (HeardPacket.Hash).
//
// Read from MeshCore companion-v1.19.0, not tried on a radio:
// BaseChatMesh::sendGroupMessage (the plaintext), Mesh::createGroupDatagram
// and Utils::encryptThenMAC (the payload), Packet::calculatePacketHash, and
// docs/companion_protocol.md "Channel Types" (the hashtag key).

// ChannelKeySize is a channel's key length. The firmware keeps 32 bytes and
// the companion protocol sets only 16; the rest are zero.
const ChannelKeySize = 16

// MaxGroupText is the most a channel message's "<sender>: <text>" may be
// (MAX_TEXT_LEN). The firmware cuts a longer text short, which would change
// the packet, so GroupTextPayload refuses one instead.
const MaxGroupText = 160

// PublicChannelKey is the built-in "Public" channel's key.
var PublicChannelKey = [ChannelKeySize]byte{0x8b, 0x33, 0x87, 0xe9, 0xc5, 0xcd, 0xea, 0x6a, 0xc9, 0xe5, 0xed, 0xba, 0xa1, 0x15, 0xcd, 0x72}

// HashtagChannelKey is the key of a hashtag channel: the first 16 bytes of
// SHA-256 over its name, "#" included. Anyone who knows the name has the
// key. The name is taken as given (the apps write hashtag channels in lower
// case).
func HashtagChannelKey(name string) ([ChannelKeySize]byte, error) {
	var key [ChannelKeySize]byte
	if !strings.HasPrefix(name, "#") || len(name) < 2 || len(name) > 31 || strings.ContainsAny(name, " \x00") {
		return key, errors.New("meshproto: a hashtag channel is \"#\" and a name of at most 30 bytes, with no space")
	}
	sum := sha256.Sum256([]byte(name))
	copy(key[:], sum[:])
	return key, nil
}

// ChannelHash is the byte a channel's packets carry in place of its name:
// the first byte of SHA-256 over the key. Channels can share one.
func ChannelHash(key [ChannelKeySize]byte) byte {
	sum := sha256.Sum256(key[:])
	return sum[0]
}

// GroupTextPayload is the payload of the channel text packet a node sends
// for CMD_SEND_CHANNEL_TXT_MSG: the channel hash, a 2-byte MAC and the
// encrypted "timestamp, 0, <sender>: <text>". sender is the sending node's
// own name byte for byte (valid UTF-8 or not), which the firmware puts in
// front; timestamp is the one given
// with the command.
func GroupTextPayload(key [ChannelKeySize]byte, timestamp uint32, sender, text string) ([]byte, error) {
	msg := sender + ": " + text
	if sender == "" || len(msg) > MaxGroupText || strings.IndexByte(msg, 0) >= 0 {
		return nil, errors.New("meshproto: a channel message needs a sender, no NUL, and at most 160 bytes with the sender")
	}
	plain := binary.LittleEndian.AppendUint32(make([]byte, 0, 5+len(msg)+aes.BlockSize), timestamp)
	plain = append(plain, 0) // TXT_TYPE_PLAIN
	plain = append(plain, msg...)
	for len(plain)%aes.BlockSize != 0 { // the last block is zero-padded
		plain = append(plain, 0)
	}
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, err
	}
	out := make([]byte, 1+2+len(plain))
	out[0] = ChannelHash(key)
	for i := 0; i < len(plain); i += aes.BlockSize { // AES-128, each block alone
		block.Encrypt(out[3+i:], plain[i:i+aes.BlockSize])
	}
	// The MAC is keyed with the 32 bytes the firmware keeps: the key, then zeros.
	mac := hmac.New(sha256.New, append(key[:], make([]byte, 32-ChannelKeySize)...))
	mac.Write(out[3:])
	copy(out[1:3], mac.Sum(nil))
	return out, nil
}

// PacketHash is the firmware's hash of a packet with this payload type and
// payload (Packet::calculatePacketHash), as HeardPacket.Hash gives it. Not
// for a trace, whose hash also covers its path length.
func PacketHash(kind int, payload []byte) string {
	h := sha256.New()
	h.Write([]byte{byte(kind)})
	h.Write(payload)
	return hex.EncodeToString(h.Sum(nil)[:8])
}

// GroupTextHash is the hash of the channel text packet GroupTextPayload
// describes: what every radio that hears the message reports.
func GroupTextHash(key [ChannelKeySize]byte, timestamp uint32, sender, text string) (string, error) {
	p, err := GroupTextPayload(key, timestamp, sender, text)
	if err != nil {
		return "", err
	}
	return PacketHash(PayloadGroupText, p), nil
}

// FloodPacket is a packet as a radio receives it straight from its sender:
// a plain flood with no hops yet. With PushLogRxData and the signal bytes in
// front it is the frame a node reports it in (for tests and simulators).
func FloodPacket(kind int, payload []byte) []byte {
	return append([]byte{byte(kind<<2) | RouteFlood, 0}, payload...)
}
