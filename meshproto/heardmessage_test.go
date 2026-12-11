package meshproto

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"
)

// heardGroup is the frame a node reports a channel text packet in.
func heardGroup(payload []byte) []byte {
	return rx(8, -90, FloodPacket(PayloadGroupText, payload)...)
}

func mustPayload(t *testing.T, key [ChannelKeySize]byte, ts uint32, sender, text string) []byte {
	t.Helper()
	p, err := GroupTextPayload(key, ts, sender, text)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func channels(t *testing.T, names ...string) HeardChannels {
	t.Helper()
	c, notPublic, pastLimit := NewHeardChannels(names)
	if len(notPublic)+len(pastLimit) != 0 {
		t.Fatalf("refused %q %q", notPublic, pastLimit)
	}
	return c
}

// plainText is a channel message's plaintext with any type byte, padded.
func plainText(ts uint32, typ byte, msg string) []byte {
	p := append(binary.LittleEndian.AppendUint32(nil, ts), typ)
	p = append(p, msg...)
	for len(p)%16 != 0 {
		p = append(p, 0)
	}
	return p
}

// said is the plaintext a message record carries: no padding.
func said(ts uint32, sender, text string) []byte {
	return append(binary.LittleEndian.AppendUint32(nil, ts), "\x00"+sender+": "+text...)
}

// is fails unless m is this message, proof included.
func is(t *testing.T, m *HeardMessage, channel string, ts uint32, sender, text string) {
	t.Helper()
	want := HeardMessage{Channel: channel, Plain: said(ts, sender, text), Sender: sender, Text: text, SentAt: time.Unix(int64(ts), 0).UTC()}
	if m == nil || !reflect.DeepEqual(*m, want) {
		t.Fatalf("not the %s message expected", channel)
	}
}

// sameAsUnread fails unless the record is the one ParseHeard gives: no message.
func sameAsUnread(t *testing.T, c HeardChannels, frame []byte, what string) {
	t.Helper()
	got, ok := c.ParseHeard(frame)
	want, ok2 := ParseHeard(frame)
	if !ok || !ok2 || !reflect.DeepEqual(got, want) || got.Message != nil {
		t.Errorf("%s: a message was read, or the record changed", what)
	}
}

// The Public channel's packet for a made-up message, worked out apart from
// this package: Python's hashlib and hmac and the openssl command, following
// MeshCore companion-v1.19.0 (PUBLIC_GROUP_PSK and addChannel for the key and
// the channel hash, sendGroupMessage for the plaintext, Utils::encrypt and
// encryptThenMAC for AES-128-ECB with a zero-padded last block and the first
// 2 bytes of HMAC-SHA256 keyed with the 32-byte secret).
const (
	publicVector     = "11d35ccc7432a349e1b19901121fcbbe651ea9dbe39d70b9990e9c42f01d108b0b5aa1bdf6de4197256aa2c1d899b3c3f8e87d9066e5c447ff35bd9d7864ed1c040c1a"
	publicVectorHash = "02e45a53b01abd1c"
	publicVectorTime = 1765400000
	publicVectorFrom = "Test Node"
	publicVectorText = "synthetic test vector, not a real message"
)

func TestPublicChannelVector(t *testing.T) {
	payload, _ := hex.DecodeString(publicVector)
	p, ok := channels(t, PublicChannelName).ParseHeard(heardGroup(payload))
	if !ok || p.Message == nil {
		t.Fatal("the vector was not read")
	}
	is(t, p.Message, "Public", publicVectorTime, publicVectorFrom, publicVectorText)
	if p.Hash != publicVectorHash || p.Channel != "11" || p.Sender != "" || p.Advert != nil {
		t.Fatal("the vector was read wrongly")
	}
	// Whoever gets the record can check it with nothing but the record.
	plain := said(publicVectorTime, publicVectorFrom, publicVectorText)
	m, ok := VerifyHeardMessage("Public", plain, publicVectorHash)
	if !ok {
		t.Fatal("the vector doesn't verify")
	}
	is(t, &m, "Public", publicVectorTime, publicVectorFrom, publicVectorText)
	// And the encoder builds the same bytes.
	if built := mustPayload(t, PublicChannelKey, publicVectorTime, publicVectorFrom, publicVectorText); !bytes.Equal(built, payload) {
		t.Fatal("GroupTextPayload disagrees with the vector")
	}
	b, _ := json.Marshal(p.Message)
	if string(b) != `{"channel":"Public","plain":"wN05aQBUZXN0IE5vZGU6IHN5bnRoZXRpYyB0ZXN0IHZlY3Rvciwgbm90IGEgcmVhbCBtZXNzYWdl","sender":"Test Node","text":"synthetic test vector, not a real message","sent_at":"2025-12-10T20:53:20Z"}` {
		t.Fatalf("wire form changed: %s", b)
	}
}

func TestHashtagChannelMessage(t *testing.T) {
	key, _ := HashtagChannelKey("#fire")
	frame := heardGroup(mustPayload(t, key, 1765400100, "Ridge 2", "smoke seen to the north"))
	p, _ := channels(t, "Public", "#fire").ParseHeard(frame)
	is(t, p.Message, "#fire", 1765400100, "Ridge 2", "smoke seen to the north")
	// Nobody asked for the channel: the record is what it always was.
	sameAsUnread(t, channels(t, "Public", "#sierras"), frame, "unrequested channel")
	sameAsUnread(t, HeardChannels{}, frame, "no channels")
	if plain, _ := ParseHeard(frame); plain.Message != nil {
		t.Fatal("ParseHeard reads no message")
	}
}

func TestPrivateAndDirectStayUnread(t *testing.T) {
	c := channels(t, "Public", "#fire")
	private := [ChannelKeySize]byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16}
	sameAsUnread(t, c, heardGroup(mustPayload(t, private, 1, "Ann", "for the family only")), "private channel")

	// A private channel made to carry Public's hash byte is still not Public's.
	forged := mustPayload(t, private, 1, "Ann", "for the family only")
	forged[0] = ChannelHash(PublicChannelKey)
	sameAsUnread(t, c, heardGroup(forged), "private channel with Public's hash")

	// A Public payload inside any other kind of packet is not looked at.
	public := mustPayload(t, PublicChannelKey, 1, "Ann", "hello")
	for _, kind := range []int{PayloadTextMessage, PayloadGroupData, PayloadTrace, 0, 1, 3, 7, 8} {
		frame := rx(8, -90, FloodPacket(kind, public)...)
		got, ok := c.ParseHeard(frame)
		if want, _ := ParseHeard(frame); !ok || !reflect.DeepEqual(got, want) || got.Message != nil || got.Sender != "" {
			t.Errorf("kind %d: read", kind)
		}
	}
}

func TestWrongMAC(t *testing.T) {
	c := channels(t, "Public")
	good := mustPayload(t, PublicChannelKey, 1, "Ann", "hello there")
	for i := 1; i < len(good); i++ { // any bit after the hash byte
		bad := bytes.Clone(good)
		bad[i] ^= 0x40
		sameAsUnread(t, c, heardGroup(bad), fmt.Sprintf("byte %d flipped", i))
	}
	sameAsUnread(t, c, heardGroup(good[:len(good)-1]), "cut short")
	sameAsUnread(t, c, heardGroup(good[:3]), "no ciphertext")
	sameAsUnread(t, c, heardGroup(good[:1]), "hash only")
}

// colliding finds a hashtag channel with the same 1-byte hash as key's.
func colliding(t *testing.T, key [ChannelKeySize]byte) (string, [ChannelKeySize]byte) {
	t.Helper()
	for i := 0; i < 100000; i++ {
		name := fmt.Sprintf("#t%d", i)
		if k, _ := HashtagChannelKey(name); ChannelHash(k) == ChannelHash(key) {
			return name, k
		}
	}
	t.Fatal("no collision found")
	return "", key
}

func TestChannelsSharingAHash(t *testing.T) {
	other, otherKey := colliding(t, PublicChannelKey)
	onPublic := heardGroup(mustPayload(t, PublicChannelKey, 5, "Ann", "on public"))
	onOther := heardGroup(mustPayload(t, otherKey, 5, "Bob", "on the other"))

	// Both asked for, either order: the MAC says which channel a packet is.
	for _, names := range [][]string{{other, "Public"}, {"Public", other}} {
		c := channels(t, names...)
		if p, _ := c.ParseHeard(onPublic); p.Message == nil || p.Message.Channel != "Public" || p.Message.Text != "on public" {
			t.Fatalf("%v: public not read as Public", names)
		}
		if p, _ := c.ParseHeard(onOther); p.Message == nil || p.Message.Channel != other || p.Message.Sender != "Bob" {
			t.Fatalf("%v: other not read as itself", names)
		}
	}
	// Only Public asked for: the other channel's packet, same hash, is not read.
	sameAsUnread(t, channels(t, "Public"), onOther, "colliding channel")
}

func TestOnlyPlainTextIsRead(t *testing.T) {
	c := channels(t, "Public")
	read := func(plain []byte) *HeardMessage {
		p, _ := c.ParseHeard(heardGroup(sealGroup(PublicChannelKey, plain)))
		return p.Message
	}
	if m := read(plainText(9, 0, "Ann: hi")); m == nil || m.Sender != "Ann" || m.Text != "hi" {
		t.Fatal("plain text not read")
	}
	// The low two bits aren't the type (the firmware looks at type >> 2).
	if m := read(plainText(9, 3, "Ann: hi")); m == nil {
		t.Fatal("plain text with low bits set not read")
	}
	for _, typ := range []byte{1 << 2, 2 << 2, 3 << 2, 0x80, 0xFF} { // CLI data, signed, CLI command, unknown
		if read(plainText(9, typ, "Ann: hi")) != nil {
			t.Errorf("type byte %#x read", typ)
		}
	}
	for what, msg := range map[string]string{
		"no separator":     "just some words",
		"no sender":        ": hi",
		"no text":          "Ann: ",
		"sender not UTF-8": "A\xffnn: hi",
		"text not UTF-8":   "Ann: h\xc3",
		"cut rune":         "Ann: caf\xc3",
		"sender too long":  strings.Repeat("n", MaxHeardSender+1) + ": hi",
		"text too long":    "A: " + strings.Repeat("x", MaxGroupText+1),
		"only controls":    "Ann: \n\t\x1b",
	} {
		if read(plainText(9, 0, msg)) != nil {
			t.Errorf("%s: read", what)
		}
	}
	if read([]byte{1, 2, 3, 4, 0, 'A', ':', ' '}[:0]) != nil || read(make([]byte, 16)) != nil {
		t.Error("an empty message was read")
	}
	// The sizes themselves are fine.
	if m := read(plainText(9, 0, strings.Repeat("n", MaxHeardSender)+": hi")); m == nil || len(m.Sender) != MaxHeardSender {
		t.Error("a sender of the largest size not read")
	}
	if m := read(plainText(9, 0, "A: "+strings.Repeat("x", MaxGroupText))); m == nil || len(m.Text) != MaxGroupText {
		t.Error("a text of the largest size not read")
	}
	// Control characters are left out; what follows the NUL is padding.
	m := read(plainText(9, 0, "A\x07nn: line one\r\nline\ttwo \x1b[31mred\u0085 caf\u00e9\x00"))
	if m == nil || m.Sender != "Ann" || m.Text != "line one  line two [31mred caf\u00e9" {
		t.Error("control characters not left out")
	}
	// The proof is the bytes as they were on the air, not the cleaned text.
	if m != nil && !bytes.Equal(m.Plain, []byte("\x09\x00\x00\x00\x00A\x07nn: line one\r\nline\ttwo \x1b[31mred\u0085 caf\u00e9")) {
		t.Error("plain is not the message as sent")
	}
	// So are the characters that hide or rearrange what a reader sees: a
	// right-to-left override, a zero-width space, a byte order mark, a soft
	// hyphen. A line or paragraph separator becomes a space.
	m = read(plainText(9, 0, "An\u200bn\u202e: pay \u202eeno\u202c to\u2028bob\u2029now\ufeff \u00adok \U0001f525"))
	if m == nil || m.Sender != "Ann" || m.Text != "pay eno to bob now ok \U0001f525" {
		t.Error("format characters and separators not left out")
	}
	if read(plainText(9, 0, "\u202e\u200b: hi")) != nil || read(plainText(9, 0, "Ann: \u200b\u2028")) != nil {
		t.Error("a name or a text of nothing visible was read")
	}
}

func TestNewHeardChannels(t *testing.T) {
	c, refused, past := NewHeardChannels([]string{"Public", "#fire", "Public", "#fire", "#sierrahwy4"})
	if got := strings.Join(c.Names(), ","); got != "Public,#fire,#sierrahwy4" || len(refused)+len(past) != 0 {
		t.Fatalf("%s, refused %q", got, refused)
	}
	// No name leads to a key that isn't a public channel's.
	bad := []string{"", "public", "PUBLIC", "fire", "#", "# fire", "#a b", "#a\x00", "#a\nb", "#\xff",
		"8b3387e9c5cdea6ac9e5edbaa115cd72", "izOH6cXN6mrJ5e26oRXNcg==", "Family", "#" + strings.Repeat("x", 31),
		// Names that would look like another: text reversed, a zero-width
		// space, a line separator, a soft hyphen, a byte order mark.
		"#fire\u202e", "#\u202eerif", "#fi\u200bre", "#fire\u2028", "#fire\u2029", "#fi\u00adre", "\ufeff#fire", "Public\u200b"}
	c, refused, past = NewHeardChannels(bad)
	if len(c.Names()) != 0 || len(refused) != len(bad) || len(past) != 0 {
		t.Fatalf("took %q of %q", c.Names(), bad)
	}
	// Other scripts and emoji are names like any other.
	if c, refused, _ = NewHeardChannels([]string{"#caf\u00e9", "#\u706b", "#\U0001f525"}); len(c.Names()) != 3 || len(refused) != 0 {
		t.Fatalf("refused %q", refused)
	}
	var many []string
	for i := range MaxHeardChannels + 3 {
		many = append(many, fmt.Sprintf("#c%d", i))
	}
	c, refused, past = NewHeardChannels(append(many, "Family", many[0], many[MaxHeardChannels]))
	if len(c.Names()) != MaxHeardChannels || len(past) != 3 || len(refused) != 1 {
		t.Fatalf("took %d, past the limit %q, refused %q", len(c.Names()), past, refused)
	}
	if key, ok := PublicChannel("Public"); !ok || key != PublicChannelKey {
		t.Fatal("Public")
	}
}

func testKey(seed byte) ed25519.PrivateKey {
	return ed25519.NewKeyFromSeed(bytes.Repeat([]byte{seed}, ed25519.SeedSize))
}

func TestAdvertSender(t *testing.T) {
	key := testKey(7)
	pub := hex.EncodeToString(key.Public().(ed25519.PublicKey))
	app := append([]byte{0x81}, "Test Repeater"...)
	payload := AdvertPayload(key, 1765400000, app)
	frame := rx(8, -90, FloodPacket(PayloadAdvert, payload)...)
	for _, parse := range []func([]byte) (HeardPacket, bool){ParseHeard, channels(t, "Public").ParseHeard} {
		p, ok := parse(frame)
		if !ok || p.Sender != pub || p.Kind != PayloadAdvert || p.Message != nil || p.Channel != "" {
			t.Fatalf("%+v", p)
		}
		// The advert goes whole, as the proof of its sender.
		if !bytes.Equal(p.Advert, payload) {
			t.Fatal("the record doesn't carry the advert as received")
		}
	}
	if p, _ := ParseHeard(rx(8, -90, FloodPacket(PayloadAdvert, AdvertPayload(key, 1, nil))...)); p.Sender != pub {
		t.Fatal("an advert with no app data")
	}

	bad := map[string][]byte{
		"too short":        payload[:advertFixed-1],
		"too long":         AdvertPayload(key, 1, make([]byte, maxAdvertData+1)), // signed over 33 bytes; the firmware checks 32
		"another's key":    append(bytes.Clone(testKey(8).Public().(ed25519.PublicKey)), payload[32:]...),
		"changed name":     append(bytes.Clone(payload[:len(payload)-1]), 'X'),
		"changed time":     append(append(bytes.Clone(payload[:32]), 9, 9, 9, 9), payload[36:]...),
		"zeroed signature": append(append(bytes.Clone(payload[:36]), make([]byte, 64)...), payload[100:]...),
	}
	for what, pl := range bad {
		p, ok := ParseHeard(rx(8, -90, FloodPacket(PayloadAdvert, pl)...))
		if !ok || p.Sender != "" {
			t.Errorf("%s: sender %q", what, p.Sender)
		}
	}
	// The firmware cuts app data to 32 bytes before it checks the signature,
	// so it takes an advert with bytes after them. No signature covers those:
	// anyone could add them to a node's advert and make a new packet "by" it.
	// Such a payload names nobody, and the record doesn't carry it.
	full := AdvertPayload(key, 1765400000, bytes.Repeat([]byte{'n'}, maxAdvertData))
	for _, extra := range [][]byte{nil, {0}, []byte("trailing bytes")} {
		p, ok := ParseHeard(rx(8, -90, FloodPacket(PayloadAdvert, append(bytes.Clone(full), extra...))...))
		if want := map[bool]string{true: pub}[len(extra) == 0]; !ok || p.Sender != want || (p.Advert != nil) != (want != "") {
			t.Errorf("%d bytes after the app data: sender %q", len(extra), p.Sender)
		}
	}
	// Bytes after shorter app data are part of what was signed: not the same advert.
	if p, _ := ParseHeard(rx(8, -90, FloodPacket(PayloadAdvert, append(bytes.Clone(payload), 'X'))...)); p.Sender != "" {
		t.Error("an advert with a byte added inside the signed part")
	}

	// The same bytes in another kind of packet name nobody.
	if p, _ := ParseHeard(rx(8, -90, FloodPacket(PayloadTextMessage, payload)...)); p.Sender != "" {
		t.Fatal("a direct message has no sender in its record")
	}
}

// The wire form of the two records the consumer reads.
func TestHeardRecordWireForm(t *testing.T) {
	key, _ := HashtagChannelKey("#fire")
	p, _ := channels(t, "#fire").ParseHeard(rx(-18, -97, append([]byte{0x15, 0x02, 0xAA, 0xBB},
		mustPayload(t, key, 1765400100, "Ridge 2", "smoke seen to the north")...)...))
	p.At = 1765400101250
	b, _ := json.Marshal(p)
	want := `{"t":1765400101250,"hash":"` + p.Hash + `","route":1,"kind":5,"hops":2,"hash_size":1,"path":"aabb","snr":-4.5,"rssi":-97,` +
		`"channel":"` + p.Channel + `","message":{"channel":"#fire","plain":"JN45aQBSaWRnZSAyOiBzbW9rZSBzZWVuIHRvIHRoZSBub3J0aA==","sender":"Ridge 2","text":"smoke seen to the north","sent_at":"2025-12-10T20:55:00Z"}}`
	if string(b) != want {
		t.Fatalf("got  %s\nwant %s", b, want)
	}
	t.Logf("message record: %s", b)

	key2 := testKey(7)
	a, _ := ParseHeard(rx(20, -60, FloodPacket(PayloadAdvert, AdvertPayload(key2, 1765400000, []byte{0x81, 'T'}))...))
	a.At = 1765400101250
	b, _ = json.Marshal(a)
	want = `{"t":1765400101250,"hash":"` + a.Hash + `","route":1,"kind":4,"hops":0,"snr":5,"rssi":-60,"sender":"` +
		hex.EncodeToString(key2.Public().(ed25519.PublicKey)) + `","advert":"` + base64.StdEncoding.EncodeToString(a.Advert) + `"}`
	if _, ok := VerifyHeardAdvert(a.Advert, a.Hash); !ok || len(a.Advert) != 102 {
		t.Fatal("the advert record doesn't prove itself")
	}
	if string(b) != want {
		t.Fatalf("got  %s\nwant %s", b, want)
	}
	t.Logf("advert record: %s", b)
}

// A heard message stays under the control limit however long its records'
// messages are, JSON escapes included.
func TestHeardFit(t *testing.T) {
	big := HeardPacket{At: 1765400000000, Hash: "0123456789abcdef", Route: 3, Kind: PayloadGroupText,
		Hops: 63, HashSize: 1, Path: strings.Repeat("ab", 63), SNR: -12.25, RSSI: -120, Scoped: true, Channel: "a1",
		Message: &HeardMessage{Channel: "#" + strings.Repeat("c", 30), Plain: bytes.Repeat([]byte{0xFF}, MaxGroupPlain),
			Sender: strings.Repeat("<", MaxHeardSender), Text: strings.Repeat("&", MaxGroupText), SentAt: time.Unix(1765400000, 0).UTC()}}
	advert := HeardPacket{At: 1765400000000, Hash: "0123456789abcdef", Route: 3, Kind: PayloadAdvert,
		Hops: 63, HashSize: 1, Path: strings.Repeat("ab", 63), SNR: -12.25, RSSI: -120, Scoped: true,
		Sender: strings.Repeat("ab", 32), Advert: bytes.Repeat([]byte{0xFF}, MaxPacketPayload)}
	plain := big
	plain.Message = nil
	var all, plains []HeardPacket
	for range 100 {
		all = append(all, big)
		plains = append(plains, plain)
	}
	if n := HeardFit(plains); n != MaxHeardPackets {
		t.Fatalf("%d records without messages fit, want %d", n, MaxHeardPackets)
	}
	if HeardFit(nil) != 0 || HeardFit(all[:1]) != 1 || HeardFit(plains[:5]) != 5 {
		t.Fatal("short lists")
	}
	n := HeardFit(all)
	if n < 2 || n >= MaxHeardPackets {
		t.Fatalf("%d of the largest records in a message", n)
	}
	m := HeardMsg{Type: TypeHeard, Boot: "0123456789abcdef", Seq: 1 << 40, Node: strings.Repeat("ab", 32),
		From: 1765400000000, To: 1765400005000, Now: 1765400005000, Lost: 4096, Packets: all[:n]}
	if b, _ := json.Marshal(m); len(b) > MaxControlBytes {
		t.Fatalf("a message of %d records is %d bytes", n, len(b))
	}
	// Adverts carry their payload, so a message of nothing else holds fewer than 24.
	var adverts []HeardPacket
	for range 100 {
		adverts = append(adverts, advert)
	}
	n = HeardFit(adverts)
	m.Packets = adverts[:n]
	if b, _ := json.Marshal(m); n < 8 || n >= MaxHeardPackets || len(b) > MaxControlBytes {
		t.Fatalf("%d advert records in a message of %d bytes", n, len(b))
	}
	// Mixed: the count stops where the bytes run out.
	mixed := append(append([]HeardPacket{}, plains[:10]...), all[:10]...)
	if got := HeardFit(mixed); got <= 10 || got >= 20 {
		t.Fatalf("mixed: %d", got)
	}
}

// A record's message is proved by the record: the plaintext gives the
// packet's hash back, and nothing else does.
func TestVerifyHeardMessage(t *testing.T) {
	fire, _ := HashtagChannelKey("#fire")
	payload := mustPayload(t, fire, 1765400100, "Ridge 2", "smoke seen to the north")
	hash := PacketHash(PayloadGroupText, payload)
	plain := said(1765400100, "Ridge 2", "smoke seen to the north")
	m, ok := VerifyHeardMessage("#fire", plain, hash)
	if !ok {
		t.Fatal("a true message doesn't verify")
	}
	is(t, &m, "#fire", 1765400100, "Ridge 2", "smoke seen to the north")

	// Other words, or another name, under the hash of a real packet.
	for what, forged := range map[string][]byte{
		"another text":      said(1765400100, "Ridge 2", "all clear, go home"),
		"another sender":    said(1765400100, "Ridge 3", "smoke seen to the north"),
		"another time":      said(1765400101, "Ridge 2", "smoke seen to the north"),
		"a longer text":     said(1765400100, "Ridge 2", "smoke seen to the north of here"),
		"a shorter text":    said(1765400100, "Ridge 2", "smoke seen to the nort"),
		"with its NUL":      append(bytes.Clone(plain), 0),
		"with more padding": append(bytes.Clone(plain), make([]byte, 20)...),
		"header only":       plain[:5],
		"too short":         plain[:4],
		"nothing":           nil,
		"too long":          said(1, "A", strings.Repeat("x", MaxGroupPlain)),
	} {
		if _, ok := VerifyHeardMessage("#fire", forged, hash); ok {
			t.Errorf("%s: verified", what)
		}
	}
	for i := range plain { // any single byte
		bad := bytes.Clone(plain)
		bad[i] ^= 0x01
		if _, ok := VerifyHeardMessage("#fire", bad, hash); ok {
			t.Errorf("byte %d changed: verified", i)
		}
	}
	// The right words under another hash, or as another channel's.
	other := PacketHash(PayloadGroupText, mustPayload(t, fire, 1765400100, "Ridge 2", "smoke seen to the south"))
	flipped := []byte(hash)
	flipped[0] ^= 0x01 // another hex digit
	for what, try := range map[string][2]string{
		"another packet's hash": {"#fire", other},
		"one digit off":         {"#fire", string(flipped)},
		"no hash":               {"#fire", ""},
		"another channel":       {"#sierras", hash},
		"Public":                {"Public", hash},
		"not a public name":     {"Family", hash},
		"a group data packet":   {"#fire", PacketHash(PayloadGroupData, payload)},
	} {
		if _, ok := VerifyHeardMessage(try[0], plain, try[1]); ok {
			t.Errorf("%s: verified", what)
		}
	}
}

// What the bridge can't prove it doesn't report: a packet whose plaintext
// has anything but zeros after the text's first NUL can't be given back from
// the text alone. The firmware never sends one (it pads with zeros).
func TestOnlyWhatCanBeProvedIsReported(t *testing.T) {
	c := channels(t, "Public")
	seal := func(plain []byte) (frame []byte, hash string) {
		payload := sealGroup(PublicChannelKey, plain)
		return heardGroup(payload), PacketHash(PayloadGroupText, payload)
	}
	// Zeros after the text, to the end of its block: what the firmware sends.
	frame, hash := seal(plainText(7, 0, "Ann: hi"))
	p, _ := c.ParseHeard(frame)
	is(t, p.Message, "Public", 7, "Ann", "hi")
	if _, ok := VerifyHeardMessage("Public", p.Message.Plain, hash); !ok || p.Hash != hash {
		t.Fatal("the record doesn't prove its message")
	}

	// A sender that pads further, with zeros: one block more, and to the largest packet.
	for _, blocks := range []int{2, 3, MaxGroupPlain / 16} {
		padded := make([]byte, blocks*16)
		copy(padded, said(7, "Ann", "hi"))
		frame, hash := seal(padded)
		p, _ := c.ParseHeard(frame)
		is(t, p.Message, "Public", 7, "Ann", "hi")
		if _, ok := VerifyHeardMessage("Public", p.Message.Plain, hash); !ok {
			t.Fatalf("%d blocks: the record doesn't prove its message", blocks)
		}
	}
	// A text that fills its block has no NUL and no padding at all.
	full := said(7, "Ann", strings.Repeat("x", 32-5-5))
	if len(full)%16 != 0 {
		t.Fatal("the test's text doesn't fill its block")
	}
	frame, hash = seal(full)
	if p, _ := c.ParseHeard(frame); p.Message == nil || !bytes.Equal(p.Message.Plain, full) {
		t.Fatal("a text that fills its block not read")
	} else if _, ok := VerifyHeardMessage("Public", full, hash); !ok {
		t.Fatal("a text that fills its block not proved")
	}
	// A timestamp with zero bytes in it is not where the text ends.
	frame, hash = seal(plainText(0x00010000, 0, "Ann: hi"))
	if p, _ := c.ParseHeard(frame); p.Message == nil || !p.Message.SentAt.Equal(time.Unix(0x00010000, 0)) || len(p.Message.Plain) != 12 {
		t.Fatal("a timestamp with zero bytes cut the message short")
	} else if _, ok := VerifyHeardMessage("Public", p.Message.Plain, hash); !ok {
		t.Fatal("not proved")
	}

	// Anything but zeros after the NUL: a record with no message.
	for what, plain := range map[string][]byte{
		"text after the NUL":   plainText(7, 0, "Ann: hi\x00and more"),
		"one byte at the end":  append(plainText(7, 0, "Ann: hi")[:15], 1),
		"a second block of it": append(plainText(7, 0, "Ann: hi"), bytes.Repeat([]byte{0xAA}, 16)...),
	} {
		frame, hash := seal(plain)
		sameAsUnread(t, c, frame, what)
		if _, ok := VerifyHeardMessage("Public", said(7, "Ann", "hi"), hash); ok {
			t.Errorf("%s: the text alone proves a packet that held more", what)
		}
	}
}

// An advert's record is proved by the advert: signed by the key it names,
// and the packet the hash is of.
func TestVerifyHeardAdvert(t *testing.T) {
	key := testKey(7)
	pub := [32]byte(key.Public().(ed25519.PublicKey))
	payload := AdvertPayload(key, 1765400000, append([]byte{0x81}, "Test Repeater"...))
	p, ok := ParseHeard(rx(8, -90, FloodPacket(PayloadAdvert, payload)...))
	if !ok || !bytes.Equal(p.Advert, payload) || p.Sender != hex.EncodeToString(pub[:]) {
		t.Fatal("the record doesn't carry the advert")
	}
	if sender, ok := VerifyHeardAdvert(p.Advert, p.Hash); !ok || sender != pub {
		t.Fatal("a true advert doesn't verify")
	}
	// The most app data an advert has, every byte of it signed, verifies.
	most := AdvertPayload(key, 1765400000, bytes.Repeat([]byte{'n'}, maxAdvertData))
	if sender, ok := VerifyHeardAdvert(most, PacketHash(PayloadAdvert, most)); !ok || sender != pub {
		t.Fatal("an advert with the most app data doesn't verify")
	}
	// Bytes after that are signed by nobody: with them anyone could make
	// packet after packet out of one true advert. It verifies under no hash.
	for _, extra := range []string{"\x00", "more", strings.Repeat("x", MaxPacketPayload-len(most))} {
		long := append(bytes.Clone(most), extra...)
		if _, ok := VerifyHeardAdvert(long, PacketHash(PayloadAdvert, long)); ok {
			t.Fatalf("an advert with %d unsigned bytes verified", len(extra))
		}
		if _, ok := VerifyHeardAdvert(long, PacketHash(PayloadAdvert, most)); ok {
			t.Fatalf("an advert with %d unsigned bytes verified under the true advert's hash", len(extra))
		}
	}

	// Another node's key in place of the true one: the signature isn't its.
	forgedKey := append(bytes.Clone(testKey(8).Public().(ed25519.PublicKey)), payload[32:]...)
	if _, ok := VerifyHeardAdvert(forgedKey, p.Hash); ok {
		t.Fatal("a forged key verified against the true hash")
	}
	if _, ok := VerifyHeardAdvert(forgedKey, PacketHash(PayloadAdvert, forgedKey)); ok {
		t.Fatal("a forged key verified against its own hash")
	}
	// A true advert of another node, under this packet's hash.
	another := AdvertPayload(testKey(8), 1765400000, []byte{0x81, 'X'})
	if _, ok := VerifyHeardAdvert(another, p.Hash); ok {
		t.Fatal("another node's advert verified under this hash")
	}
	if sender, ok := VerifyHeardAdvert(another, PacketHash(PayloadAdvert, another)); !ok || sender == pub {
		t.Fatal("another node's advert under its own hash is its own")
	}
	for i := range payload { // any single byte
		bad := bytes.Clone(payload)
		bad[i] ^= 0x01
		if _, ok := VerifyHeardAdvert(bad, p.Hash); ok {
			t.Errorf("byte %d changed: verified", i)
		}
		if _, ok := VerifyHeardAdvert(bad, PacketHash(PayloadAdvert, bad)); ok {
			t.Errorf("byte %d changed, hash to match: verified", i)
		}
	}
	for what, pl := range map[string][]byte{"nothing": nil, "too short": payload[:99], "too long": make([]byte, MaxPacketPayload+1)} {
		if _, ok := VerifyHeardAdvert(pl, PacketHash(PayloadAdvert, pl)); ok {
			t.Errorf("%s: verified", what)
		}
	}
	if _, ok := VerifyHeardAdvert(payload, PacketHash(PayloadTextMessage, payload)); ok {
		t.Error("the hash of another kind of packet verified")
	}
}
