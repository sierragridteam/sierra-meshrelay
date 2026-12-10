// Package meshsim is a fake MeshCore companion node with repeaters in radio
// range, for testing code that uses meshops: contacts, repeater login,
// status, telemetry and the device clock. It answers frames like
// examples/companion_radio does, with the repeaters behaving like
// examples/simple_repeater.
package meshsim

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"sync"
	"time"

	"github.com/sierragridteam/sierra-meshrelay/meshproto"
)

// Repeater is a repeater in the fake node's radio range.
type Repeater struct {
	Pubkey        string // 64 hex
	Name          string
	AdminPassword string
	GuestPassword string
	// ROPassword is the read-only password (firmware 1.19 "ro.password");
	// "" means none is set, as on a repeater out of the box.
	ROPassword string
	// NoSubscribe makes it firmware before 1.19: a subscribe request gets no
	// answer.
	NoSubscribe bool
	// Sensors is more Cayenne LPP its telemetry carries after its own
	// voltage and temperature (a board with current or environment sensors).
	Sensors []byte
	// Region is its default region. Without one it refuses a subscription
	// (no scope to push in).
	Region string
	// Unreachable repeaters never answer over the mesh.
	Unreachable bool
	BatteryMV   uint16
	UptimeS     uint32
	TempC       float64
	// Advert is the raw advert packet a node that heard it stores (and
	// CMD_EXPORT_CONTACT returns); nil means none stored.
	Advert []byte
}

// Node is a fake companion node. The zero value is not usable; use New.
type Node struct {
	mu        sync.Mutex
	contacts  []contact
	repeaters map[string]*Repeater
	clock     time.Duration     // offset from the real clock
	lastSent  uint32            // last request timestamp (getCurrentTimeUnique)
	lastLogin map[string]uint32 // per repeater: the newest login timestamp it accepted
	roles     map[string]byte   // per repeater: the role this node is logged in with
	subs      map[string]*sub   // per repeater: this node's telemetry subscription
	// pendingStatus is the repeater the companion awaits a status reply
	// from. Like the firmware it matches by sender alone, so a push from
	// that repeater is taken for the reply.
	pendingStatus string
	reqTag        uint32
	out           func([]byte)  // where frames the node sends on its own go
	name          string        // the node's own name, put in front of channel messages
	lose, mute    map[byte]int  // commands to drop, or to act on without answering
	refuse        map[byte]byte // commands to refuse once, with this error code
	got           [][]byte      // the channel commands received (3, 32), as sent
	channels      []channel     // channel slots; an empty one has no name and a zero key
	sent          [][]byte      // packets the node transmitted for channel messages

	// MaxContacts is the contacts table size (default 100).
	MaxContacts int
	// MeshDelay is how long a mesh reply takes (default 20ms).
	MeshDelay time.Duration

	Logins, StatusReqs, TelemetryReqs int
	Subscribes, Pushes                int
}

// channel is one channel slot.
type channel struct {
	name string
	key  [meshproto.ChannelKeySize]byte
}

// defaultChannelSlots is how many channel slots New gives a node. Builds
// have 1, 8 or 40.
const defaultChannelSlots = 8

// SetName sets the node's own name, which it puts in front of the channel
// messages it sends (default "Node").
func (n *Node) SetName(name string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.name = name
}

// Lose makes the node ignore the next n commands of this code: nothing
// happens and nothing is answered (the frame never arrived).
func (n *Node) Lose(cmd byte, times int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.lose == nil {
		n.lose = map[byte]int{}
	}
	n.lose[cmd] = times
}

// Mute makes the node act on the next n commands of this code without
// answering (the answer never arrived).
func (n *Node) Mute(cmd byte, times int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.mute == nil {
		n.mute = map[byte]int{}
	}
	n.mute[cmd] = times
}

// Refuse makes the node answer the next command of this code with an error
// frame carrying code, without acting on it.
func (n *Node) Refuse(cmd, code byte) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.refuse == nil {
		n.refuse = map[byte]byte{}
	}
	n.refuse[cmd] = code
}

// ChannelCommands returns the channel commands the node has received
// (send a message, set a slot), byte for byte, in order.
func (n *Node) ChannelCommands() [][]byte {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([][]byte(nil), n.got...)
}

// SetChannelSlots gives the node this many channel slots, keeping what the
// first ones hold.
func (n *Node) SetChannelSlots(slots int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	next := make([]channel, slots)
	copy(next, n.channels)
	n.channels = next
}

// PutChannel writes a channel slot, as the host's own app would.
func (n *Node) PutChannel(idx int, name string, key [meshproto.ChannelKeySize]byte) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.channels[idx] = channel{name: name, key: key}
}

// ChannelAt returns what a slot holds.
func (n *Node) ChannelAt(idx int) (name string, key [meshproto.ChannelKeySize]byte) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.channels[idx].name, n.channels[idx].key
}

// Sent returns the packets the node has transmitted for channel messages,
// each as another radio in range receives it (meshproto.FloodPacket).
func (n *Node) Sent() [][]byte {
	n.mu.Lock()
	defer n.mu.Unlock()
	return append([][]byte(nil), n.sent...)
}

// sub is a telemetry subscription held by a repeater for this node.
type sub struct {
	tag     [4]byte
	expires time.Time
	voltage uint16 // thresholds in LPP units (0.01 V, 0.1 °C); 0: not watched
	temp    uint16
	lastV   uint16 // what the last push carried
	lastT   int16
	pushed  bool // false until the first push
}

type contact struct {
	pubkey []byte
	typ    byte
	name   string
	advert uint32
	path   byte // 0xFF: no direct route, requests flood
	stale  bool // the direct route no longer reaches it
}

// New returns a node that has heard the given repeaters' adverts (they are in
// its contacts) and can reach them.
func New(heard ...*Repeater) *Node {
	n := &Node{repeaters: map[string]*Repeater{}, lastLogin: map[string]uint32{}, roles: map[string]byte{},
		subs: map[string]*sub{}, MaxContacts: 100,
		MeshDelay: 20 * time.Millisecond, name: "Node", channels: make([]channel, defaultChannelSlots)}
	n.channels[0] = channel{name: "Public", key: meshproto.PublicChannelKey}
	for _, r := range heard {
		n.AddInRange(r)
		pk, _ := hex.DecodeString(r.Pubkey)
		n.contacts = append(n.contacts, contact{pubkey: pk, typ: 2, name: r.Name, advert: uint32(time.Now().Unix()), path: 0xFF})
	}
	return n
}

// SetStalePath gives the node a direct route to a contact that no longer
// works (the repeater can't hear it, or a hop moved): requests sent over it
// get no answer until the path is reset and the node floods.
func (n *Node) SetStalePath(pubkey string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if i := n.find(pubkey); i >= 0 {
		n.contacts[i].path, n.contacts[i].stale = 0, true
	}
}

// PathKnown reports whether the node has a direct route to a contact.
func (n *Node) PathKnown(pubkey string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	i := n.find(pubkey)
	return i >= 0 && n.contacts[i].path != 0xFF
}

// AddInRange puts a repeater in range without the node having heard it.
func (n *Node) AddInRange(r *Repeater) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.repeaters[r.Pubkey] = r
}

// Update changes a repeater in range (its passwords, readings…) safely
// while the node is serving.
func (n *Node) Update(pubkey string, fn func(*Repeater)) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if r := n.repeaters[pubkey]; r != nil {
		fn(r)
	}
}

// Restart restarts a repeater: it forgets who was logged in with a shared
// password and every subscription, as the firmware keeps both in memory. A
// node that logged in with the admin password is saved, and stays admin.
func (n *Node) Restart(pubkey string) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.roles[pubkey] != 3 {
		delete(n.roles, pubkey)
	}
	delete(n.subs, pubkey)
}

// Counts returns Logins, StatusReqs and Subscribes, safely while the node
// is serving.
func (n *Node) Counts() (logins, statusReqs, subscribes int) {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.Logins, n.StatusReqs, n.Subscribes
}

// Subscribed reports whether a repeater holds a live subscription for this
// node, and its tag.
func (n *Node) Subscribed(pubkey string) ([4]byte, bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	s := n.subs[pubkey]
	if s == nil || !time.Now().Add(n.clock).Before(s.expires) {
		return [4]byte{}, false
	}
	return s.tag, true
}

// Tick is a repeater's once-a-minute look at its sensors: each one with a
// live subscription whose watched value moved past its threshold since its
// last push sends one (the first look after a first subscribe always does:
// there is no last push to compare with). The node hands it on as
// PUSH_CODE_BINARY_RESPONSE or, while it awaits a status reply from that
// repeater, as that reply; a node that doesn't have the repeater as a
// contact can't read it and hands on nothing. It returns how many were sent.
func (n *Node) Tick() int {
	n.mu.Lock()
	defer n.mu.Unlock()
	sent := 0
	for pk, s := range n.subs {
		r := n.repeaters[pk]
		if r == nil || r.Unreachable || n.out == nil || !time.Now().Add(n.clock).Before(s.expires) {
			continue
		}
		v, t := r.lppValues()
		moved := func(a, b int, min uint16) bool { return min > 0 && max(a-b, b-a) > int(min) }
		if s.pushed && !moved(int(v), int(s.lastV), s.voltage) && !moved(int(t), int(s.lastT), s.temp) {
			continue
		}
		s.lastV, s.lastT, s.pushed = v, t, true
		n.Pushes++
		sent++
		if n.find(pk) < 0 {
			continue // sent, and not readable by this node
		}
		body := binary.LittleEndian.AppendUint32(nil, n.now())
		body = append(body, r.lpp()...)
		var f []byte
		if n.pendingStatus == pk {
			n.pendingStatus = ""
			raw, _ := hex.DecodeString(pk)
			f = append(append([]byte{0x87, 0}, raw[:6]...), body...)
		} else {
			f = append(append([]byte{0x8C, 0}, s.tag[:]...), body...)
		}
		out := n.out
		time.AfterFunc(n.MeshDelay, func() { out(f) })
	}
	return sent
}

// SetUnreachable makes a repeater in range stop (or start) answering.
func (n *Node) SetUnreachable(pubkey string, v bool) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if r := n.repeaters[pubkey]; r != nil {
		r.Unreachable = v
	}
}

// HasContact reports whether pubkey is in the node's contacts.
func (n *Node) HasContact(pubkey string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.find(pubkey) >= 0
}

// SetClockOffset moves the node's clock (negative: behind).
func (n *Node) SetClockOffset(d time.Duration) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.clock = d
}

// ClockOffset is how far the node's clock is from the real one.
func (n *Node) ClockOffset() time.Duration {
	n.mu.Lock()
	defer n.mu.Unlock()
	return n.clock
}

func (n *Node) now() uint32 { return uint32(time.Now().Add(n.clock).Unix()) }

func (n *Node) find(pubkey string) int {
	pk, _ := hex.DecodeString(pubkey)
	for i, c := range n.contacts {
		if bytes.Equal(c.pubkey, pk) {
			return i
		}
	}
	return -1
}

// Handle answers one frame. reply may be called later, from another
// goroutine, for answers that come over the mesh. It returns false for
// commands it doesn't simulate.
func (n *Node) Handle(f []byte, reply func([]byte)) bool {
	if len(f) == 0 {
		return false
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	pkAt := func(off int) (string, bool) {
		if len(f) < off+32 {
			return "", false
		}
		return hex.EncodeToString(f[off : off+32]), true
	}
	if n.lose[f[0]] > 0 {
		n.lose[f[0]]--
		return true
	}
	n.out = reply
	if code, ok := n.refuse[f[0]]; ok {
		delete(n.refuse, f[0])
		reply([]byte{1, code})
		return true
	}
	if n.mute[f[0]] > 0 {
		n.mute[f[0]]--
		reply = func([]byte) {}
	}
	if f[0] == 3 || f[0] == 32 {
		n.got = append(n.got, append([]byte(nil), f...))
	}
	errFrame := func(code byte) { reply([]byte{1, code}) }
	switch f[0] {
	case 3: // SEND_CHANNEL_TXT_MSG: txt_type, channel_idx, timestamp, text
		if len(f) < 7 {
			return false
		}
		if f[1] != 0 {
			errFrame(1) // not plain text
			break
		}
		if int(f[2]) >= len(n.channels) {
			errFrame(2)
			break
		}
		// BaseChatMesh::sendGroupMessage: "<name>: <text>", cut to MAX_TEXT_LEN.
		text := string(f[7:])
		if over := len(n.name) + 2 + len(text) - meshproto.MaxGroupText; over > 0 {
			text = text[:len(text)-over]
		}
		payload, err := meshproto.GroupTextPayload(n.channels[f[2]].key, binary.LittleEndian.Uint32(f[3:7]), n.name, text)
		if err != nil {
			errFrame(2)
			break
		}
		n.sent = append(n.sent, meshproto.FloodPacket(meshproto.PayloadGroupText, payload))
		reply([]byte{0})
	case 31: // GET_CHANNEL
		if len(f) < 2 {
			return false
		}
		if int(f[1]) >= len(n.channels) {
			errFrame(2)
			break
		}
		c := n.channels[f[1]]
		out := make([]byte, 2+32+meshproto.ChannelKeySize)
		out[0], out[1] = 18, f[1]
		copy(out[2:2+31], c.name)
		copy(out[2+32:], c.key[:])
		reply(out)
	case 32: // SET_CHANNEL: idx, name[32], secret[16]
		if len(f) >= 2+32+32 {
			errFrame(1) // 256-bit keys aren't supported
			break
		}
		if len(f) < 2+32+meshproto.ChannelKeySize {
			return false
		}
		if int(f[1]) >= len(n.channels) {
			errFrame(2)
			break
		}
		c := channel{name: cstr(f[2 : 2+32])}
		copy(c.key[:], f[2+32:])
		n.channels[f[1]] = c
		reply([]byte{0})
	case 4: // GET_CONTACTS
		reply(binary.LittleEndian.AppendUint32([]byte{2}, uint32(len(n.contacts))))
		for _, c := range n.contacts {
			reply(contactFrame(c))
		}
		reply(binary.LittleEndian.AppendUint32([]byte{4}, n.now()))
	case 5: // GET_DEVICE_TIME
		reply(binary.LittleEndian.AppendUint32([]byte{9}, n.now()))
	case 6: // SET_DEVICE_TIME
		if len(f) < 5 {
			errFrame(4)
			return true
		}
		n.clock = time.Until(time.Unix(int64(binary.LittleEndian.Uint32(f[1:5])), 0)).Round(time.Second)
		reply([]byte{0})
	case 9: // ADD_UPDATE_CONTACT
		pk, ok := pkAt(1)
		if !ok || len(f) < 1+32+3+64+32 {
			errFrame(4)
			return true
		}
		c := contact{pubkey: f[1:33], typ: f[33], path: f[35], name: cstr(f[100:132])}
		if i := n.find(pk); i >= 0 {
			n.contacts[i] = c
		} else if len(n.contacts) >= n.MaxContacts {
			errFrame(3)
			return true
		} else {
			n.contacts = append(n.contacts, c)
		}
		reply([]byte{0})
	case 13: // RESET_PATH
		pk, _ := pkAt(1)
		i := n.find(pk)
		if i < 0 {
			errFrame(2)
			return true
		}
		n.contacts[i].path, n.contacts[i].stale = 0xFF, false
		reply([]byte{0})
	case 15: // REMOVE_CONTACT
		pk, _ := pkAt(1)
		i := n.find(pk)
		if i < 0 {
			errFrame(2)
			return true
		}
		n.contacts = append(n.contacts[:i], n.contacts[i+1:]...)
		reply([]byte{0})
	case 17: // EXPORT_CONTACT
		pk, _ := pkAt(1)
		r := n.repeaters[pk]
		if n.find(pk) < 0 || r == nil || r.Advert == nil {
			errFrame(2)
			return true
		}
		reply(append([]byte{11}, r.Advert...))
	case 30: // GET_CONTACT_BY_KEY
		pk, _ := pkAt(1)
		i := n.find(pk)
		if i < 0 {
			errFrame(2)
			return true
		}
		reply(contactFrame(n.contacts[i]))
	case 26, 27, 39: // SEND_LOGIN, SEND_STATUS_REQ, SEND_TELEMETRY_REQ
		off := 1
		if f[0] == 39 {
			off = 4
		}
		pk, ok := pkAt(off)
		ci := n.find(pk)
		if !ok || ci < 0 {
			errFrame(2)
			return true
		}
		flood := n.contacts[ci].path == 0xFF
		reply(binary.LittleEndian.AppendUint32(append([]byte{6, b2u(flood)}, 1, 2, 3, 4), 500))
		r := n.repeaters[pk]
		if r == nil || r.Unreachable || n.contacts[ci].stale {
			return true
		}
		if flood {
			// The reply comes back with its route, which the node keeps.
			n.contacts[ci].path = 1
		}
		prefix := f[off : off+6]
		var push []byte
		switch f[0] {
		case 26:
			n.Logins++
			pw := string(f[33:])
			// Like RTCClock::getCurrentTimeUnique: never the same twice.
			ts := max(n.now(), n.lastSent+1)
			n.lastSent = ts
			switch {
			case ts <= n.lastLogin[pk]: // the repeater's replay protection: no answer
				return true
			case pw == r.AdminPassword && pw != "":
				push = append(append([]byte{0x85, 1}, prefix...), 0, 0, 0, 0, 3, 2)
				n.roles[pk] = 3
			case (pw == r.ROPassword && pw != "" && !r.NoSubscribe || pw == r.GuestPassword) && n.roles[pk] == 3:
				// A node saved as admin stays admin whatever shared
				// password it uses later (handleLoginReq: "shared passwords
				// don't change saved entries").
				push = append(append([]byte{0x85, 1}, prefix...), 0, 0, 0, 0, 3, 2)
			case pw == r.ROPassword && pw != "" && !r.NoSubscribe:
				push = append(append([]byte{0x85, 0}, prefix...), 0, 0, 0, 0, 1, 2)
				n.roles[pk] = 1
			case pw == r.GuestPassword:
				push = append(append([]byte{0x85, 0}, prefix...), 0, 0, 0, 0, 0, 2)
				n.roles[pk] = 0
			default:
				push = append([]byte{0x86, 0}, prefix...)
			}
			if push[0] == 0x85 {
				n.lastLogin[pk] = ts
			}
		case 27:
			n.StatusReqs++
			push = append(append([]byte{0x87, 0}, prefix...), r.stats()...)
			n.pendingStatus = pk
			delay := n.MeshDelay
			time.AfterFunc(delay, func() {
				n.mu.Lock()
				waiting := n.pendingStatus == pk
				if waiting {
					n.pendingStatus = ""
				}
				n.mu.Unlock()
				if waiting { // else a push was taken for it, and this one is nobody's
					reply(push)
				}
			})
			return true
		case 39:
			n.TelemetryReqs++
			push = append(append([]byte{0x8B, 0}, prefix...), r.lpp()...)
		}
		delay := n.MeshDelay
		time.AfterFunc(delay, func() { reply(push) })
	case 50: // SEND_BINARY_REQ: pubkey, then the request
		pk, ok := pkAt(1)
		ci := n.find(pk)
		if !ok || ci < 0 || len(f) < 34 {
			errFrame(2)
			return true
		}
		flood := n.contacts[ci].path == 0xFF
		n.reqTag++
		tag := binary.LittleEndian.AppendUint32(nil, n.reqTag)
		reply(binary.LittleEndian.AppendUint32(append([]byte{6, b2u(flood)}, tag...), 500))
		r := n.repeaters[pk]
		if r == nil || r.Unreachable || n.contacts[ci].stale {
			return true
		}
		if flood {
			n.contacts[ci].path = 1
		}
		req := f[33:]
		role, in := n.roles[pk]
		if r.NoSubscribe || !in || role < 1 {
			return true // unknown to old firmware, and not for a guest: no answer
		}
		var resp []byte
		switch req[0] {
		case 8: // SUBSCRIBE: tag(4), secs(2), reserved, thresholds length, thresholds
			n.Subscribes++
			resp = make([]byte, 4) // no lifetime: refused
			if len(req) >= 9 && r.Region != "" && int(req[8]) >= 3 && int(req[8]) <= 14 && len(req) >= 9+int(req[8]) {
				secs := min(binary.LittleEndian.Uint16(req[5:]), 3600)
				s := &sub{expires: time.Now().Add(n.clock).Add(time.Duration(secs) * time.Second)}
				copy(s.tag[:], req[1:5])
				for d := req[9 : 9+int(req[8])]; len(d) >= 4; d = d[4:] {
					switch {
					case d[0] == 1 && d[1] == 116:
						s.voltage = binary.BigEndian.Uint16(d[2:])
					case d[0] == 1 && d[1] == 103:
						s.temp = binary.BigEndian.Uint16(d[2:])
					}
				}
				if old := n.subs[pk]; old != nil { // a renewal keeps what was last pushed
					s.lastV, s.lastT, s.pushed = old.lastV, old.lastT, old.pushed
				}
				n.subs[pk] = s
				resp = append(binary.LittleEndian.AppendUint16(nil, secs), 0, 0)
				resp = append(resp, r.Region...)
			}
		case 9: // UNSUBSCRIBE
			delete(n.subs, pk)
			resp = make([]byte, 8)
		default:
			return true
		}
		push := append(append([]byte{0x8C, 0}, tag...), resp...)
		time.AfterFunc(n.MeshDelay, func() { reply(push) })
	default:
		return false
	}
	return true
}

// lppValues is the repeater's voltage (0.01 V) and temperature (0.1 °C).
func (r *Repeater) lppValues() (uint16, int16) {
	return uint16(float64(r.BatteryMV) / 10), int16(r.TempC * 10)
}

func (r *Repeater) stats() []byte {
	b := make([]byte, 56)
	binary.LittleEndian.PutUint16(b[0:], r.BatteryMV)
	binary.LittleEndian.PutUint16(b[2:], 2)
	binary.LittleEndian.PutUint16(b[4:], uint16(0xFFFF-110+1)) // -110 dBm
	binary.LittleEndian.PutUint16(b[6:], uint16(0xFFFF-80+1))  // -80 dBm
	binary.LittleEndian.PutUint32(b[8:], 1000)
	binary.LittleEndian.PutUint32(b[12:], 900)
	binary.LittleEndian.PutUint32(b[16:], 120)
	binary.LittleEndian.PutUint32(b[20:], r.UptimeS)
	binary.LittleEndian.PutUint16(b[42:], 22) // SNR 5.5 dB
	return b
}

func (r *Repeater) lpp() []byte {
	v, ti := r.lppValues()
	t := uint16(ti)
	return append([]byte{1, 116, byte(v >> 8), byte(v), 1, 103, byte(t >> 8), byte(t)}, r.Sensors...)
}

func contactFrame(c contact) []byte {
	f := append([]byte{3}, c.pubkey...)
	f = append(f, c.typ, 0, c.path)
	f = append(f, make([]byte, 64)...)
	name := make([]byte, 32)
	copy(name[:31], c.name)
	f = append(f, name...)
	f = binary.LittleEndian.AppendUint32(f, c.advert)
	return append(f, make([]byte, 12)...)
}

func b2u(b bool) byte {
	if b {
		return 1
	}
	return 0
}

func cstr(b []byte) string {
	if i := bytes.IndexByte(b, 0); i >= 0 {
		b = b[:i]
	}
	return string(b)
}
