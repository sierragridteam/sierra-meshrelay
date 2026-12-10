package meshproto

import (
	"bytes"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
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

// sameAsUnread fails unless the record is the one ParseHeard gives: no message.
func sameAsUnread(t *testing.T, c HeardChannels, frame []byte, what string) {
	t.Helper()
	got, ok := c.ParseHeard(frame)
	want, ok2 := ParseHeard(frame)
	if !ok || !ok2 || got != want || got.Message != nil {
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
	want := HeardMessage{Channel: "Public", Sender: publicVectorFrom, Text: publicVectorText,
		SentAt: time.Unix(publicVectorTime, 0).UTC()}
	if *p.Message != want || p.Hash != publicVectorHash || p.Channel != "11" || p.Sender != "" {
		t.Fatal("the vector was read wrongly")
	}
	// And the encoder builds the same bytes.
	if built := mustPayload(t, PublicChannelKey, publicVectorTime, publicVectorFrom, publicVectorText); !bytes.Equal(built, payload) {
		t.Fatal("GroupTextPayload disagrees with the vector")
	}
	b, _ := json.Marshal(p.Message)
	if string(b) != `{"channel":"Public","sender":"Test Node","text":"synthetic test vector, not a real message","sent_at":"2025-12-10T20:53:20Z"}` {
		t.Fatalf("wire form changed: %s", b)
	}
}

func TestHashtagChannelMessage(t *testing.T) {
	key, _ := HashtagChannelKey("#fire")
	frame := heardGroup(mustPayload(t, key, 1765400100, "Ridge 2", "smoke seen to the north"))
	p, _ := channels(t, "Public", "#fire").ParseHeard(frame)
	if p.Message == nil || *p.Message != (HeardMessage{"#fire", "Ridge 2", "smoke seen to the north", time.Unix(1765400100, 0).UTC()}) {
		t.Fatal("not read")
	}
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
		if want, _ := ParseHeard(frame); !ok || got != want || got.Message != nil || got.Sender != "" {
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
	m := read(plainText(9, 0, "A\x07nn: line one\r\nline\ttwo \x1b[31mred\u0085 café\x00after"))
	if m == nil || m.Sender != "Ann" || m.Text != "line one  line two [31mred café" {
		t.Error("control characters not left out")
	}
	if m != nil && !m.Valid() {
		t.Error("what is read must be valid")
	}
	// So are the characters that hide or rearrange what a reader sees: a
	// right-to-left override, a zero-width space, a byte order mark, a soft
	// hyphen. A line or paragraph separator becomes a space.
	m = read(plainText(9, 0, "An\u200bn\u202e: pay \u202eeno\u202c to\u2028bob\u2029now\ufeff \u00adok \U0001f525"))
	if m == nil || m.Sender != "Ann" || m.Text != "pay eno to bob now ok \U0001f525" || !m.Valid() {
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

func TestHeardMessageValid(t *testing.T) {
	ok := HeardMessage{Channel: "#fire", Sender: "Ann", Text: "hi"}
	if !ok.Valid() {
		t.Fatal("a good message")
	}
	for what, m := range map[string]HeardMessage{
		"private name":    {Channel: "Family", Sender: "Ann", Text: "hi"},
		"no sender":       {Channel: "#fire", Text: "hi"},
		"no text":         {Channel: "#fire", Sender: "Ann"},
		"long sender":     {Channel: "#fire", Sender: strings.Repeat("n", 65), Text: "hi"},
		"long text":       {Channel: "#fire", Sender: "Ann", Text: strings.Repeat("x", 161)},
		"control in text": {Channel: "#fire", Sender: "Ann", Text: "a\nb"},
		"override":        {Channel: "#fire", Sender: "Ann", Text: "a\u202eb"},
		"zero width":      {Channel: "#fire", Sender: "An\u200bn", Text: "hi"},
		"line separator":  {Channel: "#fire", Sender: "Ann", Text: "a\u2028b"},
		"odd channel":     {Channel: "#fi\u200bre", Sender: "Ann", Text: "hi"},
		"bad UTF-8":       {Channel: "#fire", Sender: "A\xff", Text: "hi"},
	} {
		if m.Valid() {
			t.Errorf("%s: valid", what)
		}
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
		// Nothing else of the advert: not its name, not its timestamp.
		if b, _ := json.Marshal(p); strings.Contains(string(b), "Repeater") || strings.Contains(string(b), hex.EncodeToString([]byte("Repeater"))) {
			t.Fatalf("advert data in the record: %s", b)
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
	// so an advert it takes may have bytes after them. It names its sender too.
	full := AdvertPayload(key, 1765400000, bytes.Repeat([]byte{'n'}, maxAdvertData))
	for _, extra := range [][]byte{nil, {0}, []byte("trailing bytes")} {
		p, ok := ParseHeard(rx(8, -90, FloodPacket(PayloadAdvert, append(bytes.Clone(full), extra...))...))
		if !ok || p.Sender != pub {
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
		`"channel":"` + p.Channel + `","message":{"channel":"#fire","sender":"Ridge 2","text":"smoke seen to the north","sent_at":"2025-12-10T20:55:00Z"}}`
	if string(b) != want {
		t.Fatalf("got  %s\nwant %s", b, want)
	}
	t.Logf("message record: %s", b)

	key2 := testKey(7)
	a, _ := ParseHeard(rx(20, -60, FloodPacket(PayloadAdvert, AdvertPayload(key2, 1765400000, []byte{0x81, 'T'}))...))
	a.At = 1765400101250
	b, _ = json.Marshal(a)
	want = `{"t":1765400101250,"hash":"` + a.Hash + `","route":1,"kind":4,"hops":0,"snr":5,"rssi":-60,"sender":"` +
		hex.EncodeToString(key2.Public().(ed25519.PublicKey)) + `"}`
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
		Message: &HeardMessage{Channel: "#" + strings.Repeat("c", 30), Sender: strings.Repeat("<", MaxHeardSender),
			Text: strings.Repeat("&", MaxGroupText), SentAt: time.Unix(1765400000, 0).UTC()}}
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
	// Mixed: the count stops where the bytes run out.
	mixed := append(append([]HeardPacket{}, plains[:10]...), all[:10]...)
	if got := HeardFit(mixed); got <= 10 || got >= 20 {
		t.Fatalf("mixed: %d", got)
	}
}
