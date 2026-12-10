package bridge

import (
	"bytes"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/sierragridteam/sierra-meshrelay/meshproto"
)

// fakeClock is a clock the test moves.
type fakeClock struct{ ms int64 }

func (c *fakeClock) now() time.Time { return time.UnixMilli(c.ms) }

func newTestBuffer() (*heardBuffer, *fakeClock) {
	c := &fakeClock{ms: 1_000_000}
	return &heardBuffer{steady: c.now, boot: "boot"}, c
}

// drain acknowledges every message due, checking the windows meet end to end.
func drain(t *testing.T, h *heardBuffer, from int64, quiet time.Duration) (kept, lost int, last int64) {
	t.Helper()
	last = from
	for {
		m, ok := h.next(quiet)
		if !ok {
			return kept, lost, last
		}
		if m.From != last || m.To < m.From || m.To > m.Now {
			t.Fatalf("window %d..%d (sent %d) after %d", m.From, m.To, m.Now, last)
		}
		for _, p := range m.Packets {
			if p.At < m.From || p.At > m.To {
				t.Fatalf("record at %d outside %d..%d", p.At, m.From, m.To)
			}
		}
		last = m.To
		kept += len(m.Packets)
		lost += m.Lost
		h.took(m.Seq)
	}
}

func TestHeardBufferCountsWhatItCannotKeep(t *testing.T) {
	h, c := newTestBuffer()
	h.start("node")
	h.setOn(true)
	for range maxHeardBuffered + 7 {
		c.ms++
		h.add(meshproto.HeardPacket{})
	}
	c.ms += 3_600_000
	kept, lost, last := drain(t, h, 1_000_000, 2*time.Hour)
	if kept != maxHeardBuffered || lost != 7 || last != c.ms {
		t.Fatalf("kept %d lost %d, ends %d", kept, lost, last)
	}
	if _, buffered, sent := h.counts(); buffered != 0 || sent != maxHeardBuffered {
		t.Fatalf("buffered %d sent %d", buffered, sent)
	}
}

func TestHeardBufferKeepsTheNewestStretches(t *testing.T) {
	h, c := newTestBuffer()
	h.setOn(true)
	t0 := c.ms
	for range maxHeardStretch + 3 {
		h.start("node")
		h.add(meshproto.HeardPacket{})
		c.ms += 1000
		h.stop()
		c.ms += 59_000
	}
	if _, buffered, _ := h.counts(); buffered != maxHeardStretch {
		t.Fatalf("buffered %d", buffered)
	}
	m, _ := h.next(time.Minute)
	if want := t0 + 3*60_000; m.From != want || m.To != want+1000 || len(m.Packets) != 1 {
		t.Fatalf("%+v", m)
	}
}

// Nothing is kept before a relay has asked, or with no node link up.
func TestHeardBufferOffUntilAsked(t *testing.T) {
	h, c := newTestBuffer()
	h.add(meshproto.HeardPacket{})
	h.setOn(true)
	h.add(meshproto.HeardPacket{})
	c.ms += 3_600_000
	if _, ok := h.next(time.Minute); ok {
		t.Fatal("a message with nothing listened to")
	}
	if _, buffered, _ := h.counts(); buffered != 0 {
		t.Fatalf("buffered %d", buffered)
	}
}

// A message is sent again as it was until it is acknowledged, whatever was
// heard meanwhile, and only its own acknowledgement drops it.
func TestHeardMessageRepeatsUntilAcknowledged(t *testing.T) {
	h, c := newTestBuffer()
	h.start("node")
	h.setOn(true)
	c.ms += 10
	h.add(meshproto.HeardPacket{Path: "01"})
	c.ms += 10
	first, _ := h.next(time.Hour)
	h.add(meshproto.HeardPacket{Path: "02"})
	c.ms += 5000
	again, _ := h.next(time.Hour)
	if again.Seq != first.Seq || again.To != first.To || len(again.Packets) != 1 || again.Now != c.ms {
		t.Fatalf("first %+v\nagain %+v", first, again)
	}
	h.took(first.Seq + 1) // someone else's
	h.took(first.Seq - 1)
	if m, _ := h.next(time.Hour); m.Seq != first.Seq {
		t.Fatalf("dropped by another's acknowledgement: %+v", m)
	}
	h.took(first.Seq)
	second, ok := h.next(time.Hour)
	if !ok || second.Seq != first.Seq+1 || second.From != first.To || len(second.Packets) != 1 || second.Packets[0].Path != "02" {
		t.Fatalf("second %+v", second)
	}
	if _, _, sent := h.counts(); sent != 1 {
		t.Fatalf("sent %d before the second is acknowledged", sent)
	}
}

// Each stretch says which node heard it, also when another is connected by
// the time it is sent.
func TestHeardStretchKeepsItsNode(t *testing.T) {
	h, c := newTestBuffer()
	h.setOn(true)
	h.start("node-y")
	h.add(meshproto.HeardPacket{})
	c.ms += 100
	h.stop()
	c.ms += 100
	h.start("node-x")
	c.ms += 100
	h.add(meshproto.HeardPacket{})
	a, _ := h.next(time.Hour)
	h.took(a.Seq)
	b, _ := h.next(time.Hour)
	if a.Node != "node-y" || b.Node != "node-x" || a.To != 1_000_100 || b.From != 1_000_200 {
		t.Fatalf("%+v\n%+v", a, b)
	}
}

// The oldest stretch going while its message waits for an acknowledgement
// leaves the buffer consistent.
func TestHeardEvictionWhilePending(t *testing.T) {
	h, c := newTestBuffer()
	h.setOn(true)
	h.start("node")
	h.add(meshproto.HeardPacket{})
	c.ms += 10
	h.stop()
	p, _ := h.next(time.Hour)
	for range maxHeardStretch {
		c.ms += 10
		h.start("node")
		h.add(meshproto.HeardPacket{})
		c.ms += 10
		h.stop()
	}
	h.took(p.Seq) // too late: its stretch is gone
	kept := 0
	for {
		m, ok := h.next(time.Hour)
		if !ok {
			break
		}
		if len(m.Packets) != 1 || m.Seq == p.Seq {
			t.Fatalf("%+v", m)
		}
		kept++
		h.took(m.Seq)
	}
	if _, buffered, sent := h.counts(); kept != maxHeardStretch || buffered != 0 || sent != maxHeardStretch {
		t.Fatalf("kept %d buffered %d sent %d", kept, buffered, sent)
	}
}

// The computer slept (its clock ran on, the steady one didn't): the bridge
// can't say it listened through that. The stretch ends where it last knew
// the time, a new one starts after, and what was heard before keeps its time.
func TestSleepEndsTheStretch(t *testing.T) {
	steady := &fakeClock{ms: 1_000_000}
	wall := &fakeClock{ms: 1_000_000}
	tick := func(ms int64) { steady.ms += ms; wall.ms += ms }
	h := &heardBuffer{steady: steady.now, wall: wall.now, boot: "boot"}
	h.setOn(true)
	h.start("node")
	tick(1000)
	h.add(meshproto.HeardPacket{Path: "01"})
	tick(2000)
	h.touch() // the last moment the bridge knows it was awake
	wall.ms += 8 * 3_600_000
	tick(500)
	h.add(meshproto.HeardPacket{Path: "02"})

	a, _ := h.next(time.Hour)
	h.took(a.Seq)
	b, _ := h.next(time.Hour)
	awake := int64(1_003_000)
	if a.From != 1_000_000 || a.To != awake || len(a.Packets) != 1 || a.Packets[0].At != 1_001_000 {
		t.Fatalf("before the sleep: %+v", a)
	}
	woke := awake + 8*3_600_000 + 500
	if b.From != woke || len(b.Packets) != 1 || b.Packets[0].At != woke || b.Now != woke || b.Boot != a.Boot {
		t.Fatalf("after the sleep: %+v (woke %d)", b, woke)
	}
	// The computer's clock set back, or forward a little, changes nothing.
	h.took(b.Seq)
	wall.ms -= 2 * 3_600_000
	tick(10)
	h.add(meshproto.HeardPacket{})
	wall.ms += 3000
	tick(10)
	h.add(meshproto.HeardPacket{})
	c, _ := h.next(time.Hour)
	if c.From != b.To || len(c.Packets) != 2 || c.To != woke+20 {
		t.Fatalf("after the clock was set: %+v", c)
	}
	h.took(c.Seq)

	// A sleep after the clock was set back is still a sleep: the gain is
	// measured from the last reading, not from when the bridge started.
	tick(1000)
	h.touch()
	wall.ms += 3_600_000
	tick(200)
	h.add(meshproto.HeardPacket{Path: "03"})
	d, _ := h.next(time.Hour)
	h.took(d.Seq)
	e, _ := h.next(time.Hour)
	if d.From != c.To || d.To != woke+1020 || len(d.Packets) != 0 {
		t.Fatalf("up to the second sleep: %+v", d)
	}
	if want := woke + 1020 + 3_600_000 + 200; e.From != want || len(e.Packets) != 1 || e.Packets[0].At != want {
		t.Fatalf("after the second sleep: %+v (want %d)", e, want)
	}

	// Two short naps are two gaps, each where it happened.
	h.took(e.Seq)
	for range 2 {
		tick(1000)
		h.touch()
		wall.ms += 20_000
		tick(100)
		h.touch()
	}
	var spans [][2]int64
	for {
		m, ok := h.next(0)
		if !ok {
			break
		}
		spans = append(spans, [2]int64{m.From, m.To})
		h.took(m.Seq)
		if len(spans) > 5 {
			break
		}
	}
	if len(spans) < 3 || spans[1][0]-spans[0][1] != 20_100 || spans[2][0]-spans[1][1] != 20_100 {
		t.Fatalf("spans %v", spans)
	}
}

// The bridge's clock for heard records doesn't follow the wall clock being
// set: it is the start time plus the time run.
func TestSteadyClock(t *testing.T) {
	b := &Bridge{started: time.Now()}
	a := b.steady()
	time.Sleep(5 * time.Millisecond)
	if d := b.steady().Sub(a); d < 5*time.Millisecond || d > time.Second {
		t.Fatalf("ran %s", d)
	}
	// Stripping the monotonic reading is what a wall-clock step would act
	// on; steady is built from readings that keep it.
	if b.started.Round(0).Equal(b.started) && b.started.String() == b.started.Round(0).String() {
		t.Fatal("started has no monotonic reading")
	}
}

// When the relay stops asking for a channel, a message of it still waiting
// doesn't go: not in what is buffered, and not in what is sent again.
func TestChannelNoLongerAskedIsTakenOut(t *testing.T) {
	h, _ := newTestBuffer()
	both, _, _ := meshproto.NewHeardChannels([]string{"Public", "#fire"})
	h.setChannels(both, refusedChannels{})
	h.setOn(true)
	h.start("node")
	fire, _ := meshproto.HashtagChannelKey("#fire")
	for _, key := range [][meshproto.ChannelKeySize]byte{meshproto.PublicChannelKey, fire, meshproto.PublicChannelKey, fire} {
		p, err := meshproto.GroupTextPayload(key, 1, "Ann", "hello")
		if err != nil {
			t.Fatal(err)
		}
		h.read(append([]byte{meshproto.PushLogRxData, 0, 0}, meshproto.FloodPacket(meshproto.PayloadGroupText, p)...))
	}
	m, ok := h.next(0)
	if !ok || len(m.Packets) != 4 || m.Packets[1].Message == nil || m.Packets[1].Message.Channel != "#fire" {
		t.Fatalf("%+v", m)
	}

	public, _, _ := meshproto.NewHeardChannels([]string{"Public"})
	var many []string
	for i := range maxRefusedShown + 5 {
		many = append(many, fmt.Sprintf("Family %d %s", i, make([]byte, 100)))
	}
	h.setChannels(public, refusedOf(many, []string{"#x", "#y"}))
	again, _ := h.next(0)
	if again.Seq != m.Seq || len(again.Packets) != 4 {
		t.Fatalf("sent again as %+v", again)
	}
	for i, p := range again.Packets {
		if (p.Message != nil) != (i%2 == 0) || p.Message != nil && p.Message.Channel != "Public" {
			t.Fatalf("record %d after the change", i)
		}
	}
	if _, r := h.reading(); len(r.notPublic) != maxRefusedShown || r.more != 5 || r.pastLimit != 2 ||
		len(r.notPublic[1]) > maxRefusedNameSize || r.count() != maxRefusedShown+7 {
		t.Fatalf("refused %+v", r)
	}

	// And with none asked, none is read.
	h.setChannels(meshproto.HeardChannels{}, refusedChannels{})
	h.took(m.Seq)
	p, _ := meshproto.GroupTextPayload(meshproto.PublicChannelKey, 1, "Ann", "hello")
	h.read(append([]byte{meshproto.PushLogRxData, 0, 0}, meshproto.FloodPacket(meshproto.PayloadGroupText, p)...))
	if m, ok := h.next(0); !ok || len(m.Packets) != 1 || m.Packets[0].Message != nil {
		t.Fatalf("%+v", m)
	}
}

// A message never outgrows the control limit, however long its records' texts.
func TestHeardMessageSizedByItsMessages(t *testing.T) {
	h, _ := newTestBuffer()
	public, _, _ := meshproto.NewHeardChannels([]string{"Public"})
	h.setChannels(public, refusedChannels{})
	h.setOn(true)
	h.start("node")
	p, err := meshproto.GroupTextPayload(meshproto.PublicChannelKey, 1, "<<<<<<<<", string(bytes.Repeat([]byte("&"), 150)))
	if err != nil {
		t.Fatal(err)
	}
	for range 30 {
		h.read(append([]byte{meshproto.PushLogRxData, 0, 0}, meshproto.FloodPacket(meshproto.PayloadGroupText, p)...))
	}
	total := 0
	for {
		m, ok := h.next(time.Hour)
		if !ok || len(m.Packets) == 0 {
			break
		}
		if b, _ := json.Marshal(m); len(b) > meshproto.MaxControlBytes {
			t.Fatalf("a heard message of %d bytes", len(b))
		}
		total += len(m.Packets)
		h.took(m.Seq)
	}
	if total != 30 {
		t.Fatalf("%d records sent of 30", total)
	}
}
