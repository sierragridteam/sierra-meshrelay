package bridge

import (
	"testing"
	"time"

	"github.com/sierragridteam/sierra-meshrelay/meshproto"
)

func TestHeardBufferCountsWhatItCannotKeep(t *testing.T) {
	var h heardBuffer
	t0 := time.UnixMilli(1_000_000)
	h.start(t0)
	h.setOn(true, t0)
	for i := range maxHeardBuffered + 7 {
		h.add(meshproto.HeardPacket{At: t0.UnixMilli() + int64(i)})
	}
	now := t0.Add(time.Hour)
	var kept, lost int
	last := t0.UnixMilli()
	for {
		m, ok := h.next(now, time.Hour*2)
		if !ok {
			break
		}
		if m.From != last || m.To < m.From {
			t.Fatalf("from %d after %d (to %d)", m.From, last, m.To)
		}
		last = m.To
		kept += len(m.Packets)
		lost += m.Lost
		h.took(m)
	}
	if kept != maxHeardBuffered || lost != 7 || last != now.UnixMilli() {
		t.Fatalf("kept %d lost %d, ends %d", kept, lost, last)
	}
	if _, buffered, sent := h.counts(); buffered != 0 || sent != maxHeardBuffered {
		t.Fatalf("buffered %d sent %d", buffered, sent)
	}
}

func TestHeardBufferKeepsTheNewestStretches(t *testing.T) {
	var h heardBuffer
	t0 := time.UnixMilli(1_000_000)
	h.setOn(true, t0)
	for i := range maxHeardStretch + 3 {
		at := t0.Add(time.Duration(i) * time.Minute)
		h.start(at)
		h.add(meshproto.HeardPacket{At: at.UnixMilli()})
		h.stop(at.Add(time.Second))
	}
	if _, buffered, _ := h.counts(); buffered != maxHeardStretch {
		t.Fatalf("buffered %d", buffered)
	}
	m, _ := h.next(t0.Add(time.Hour), time.Minute)
	if want := t0.Add(3 * time.Minute).UnixMilli(); m.From != want || m.To != want+1000 || len(m.Packets) != 1 {
		t.Fatalf("%+v", m)
	}
}

// Nothing is kept before a relay has asked, or with no node link up.
func TestHeardBufferOffUntilAsked(t *testing.T) {
	var h heardBuffer
	t0 := time.UnixMilli(1_000_000)
	h.add(meshproto.HeardPacket{At: 1})
	h.setOn(true, t0)
	h.add(meshproto.HeardPacket{At: 2})
	if _, ok := h.next(t0.Add(time.Hour), time.Minute); ok {
		t.Fatal("a message with nothing listened to")
	}
	if _, buffered, _ := h.counts(); buffered != 0 {
		t.Fatalf("buffered %d", buffered)
	}
}
