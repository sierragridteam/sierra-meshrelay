package meshops

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/sierragridteam/sierra-meshrelay/meshproto"
)

// Channels on a node (CMD_GET_CHANNEL, CMD_SET_CHANNEL,
// CMD_SEND_CHANNEL_TXT_MSG), read from MeshCore companion-v1.19.0
// (examples/companion_radio/MyMesh.cpp, docs/companion_protocol.md).

const (
	cmdSendChannelTxtMsg byte = 3
	cmdGetChannel        byte = 31
	cmdSetChannel        byte = 32
	respChannelInfo      byte = 18

	// maxChannelSlots bounds the walk over a node's slots. Builds have 1, 8
	// or 40.
	maxChannelSlots = 64
)

// ErrNoFreeChannel means every channel slot on the node is in use.
var ErrNoFreeChannel = errors.New("the node has no free channel slot")

// Channel is one channel slot on a node. Key is a secret for a private
// channel: never log it.
type Channel struct {
	Index int
	Name  string
	Key   [meshproto.ChannelKeySize]byte
}

// Empty reports whether the slot is unused: no name and an all-zero key,
// which is how the firmware and the apps mark one.
func (c Channel) Empty() bool {
	return c.Name == "" && c.Key == [meshproto.ChannelKeySize]byte{}
}

// Channel reads one slot. A slot past the node's last gives a RefusedError
// with ErrCodeNotFound.
func (s *Session) Channel(ctx context.Context, idx int) (Channel, error) {
	if idx < 0 || idx > 255 {
		return Channel{}, fmt.Errorf("meshops: channel index %d", idx)
	}
	f, err := s.call(ctx, []byte{cmdGetChannel, byte(idx)}, respChannelInfo)
	if err != nil {
		return Channel{}, err
	}
	if len(f) < 2+nameSize+meshproto.ChannelKeySize || int(f[1]) != idx {
		return Channel{}, fmt.Errorf("short or misplaced CHANNEL_INFO (%d bytes)", len(f))
	}
	c := Channel{Index: idx, Name: cString(f[2 : 2+nameSize])}
	copy(c.Key[:], f[2+nameSize:])
	return c, nil
}

// Channels reads every slot the node has, used or not.
func (s *Session) Channels(ctx context.Context) ([]Channel, error) {
	var out []Channel
	for i := 0; i < maxChannelSlots; i++ {
		c, err := s.Channel(ctx, i)
		var re *RefusedError
		if errors.As(err, &re) && len(out) > 0 {
			return out, nil // past the last slot
		}
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, nil
}

// SetChannel writes a slot, replacing what it held.
func (s *Session) SetChannel(ctx context.Context, idx int, name string, key [meshproto.ChannelKeySize]byte) error {
	if idx < 0 || idx > 255 || len(name) >= nameSize {
		return fmt.Errorf("meshops: channel index %d or a name over %d bytes", idx, nameSize-1)
	}
	f := make([]byte, 2+nameSize+meshproto.ChannelKeySize)
	f[0], f[1] = cmdSetChannel, byte(idx)
	copy(f[2:], name)
	copy(f[2+nameSize:], key[:])
	_, err := s.call(ctx, f, respOK)
	return err
}

// ClearChannel empties a slot: no name and an all-zero key.
func (s *Session) ClearChannel(ctx context.Context, idx int) error {
	return s.SetChannel(ctx, idx, "", [meshproto.ChannelKeySize]byte{})
}

// EnsureChannel returns the slot holding the channel with this key, adding
// it under name to the first empty slot when the node doesn't have it. It
// never writes a slot in use: with none empty it gives ErrNoFreeChannel.
func (s *Session) EnsureChannel(ctx context.Context, name string, key [meshproto.ChannelKeySize]byte) (idx int, added bool, err error) {
	return s.EnsureChannelAt(ctx, name, key, -1, nil)
}

// EnsureChannelAt is EnsureChannel that looks at slot hint first (the slot
// the channel was in last time; negative for none), so a node whose slots
// haven't changed costs one read instead of a walk over all of them. A
// hinted slot that holds the key is used; one that is empty takes the
// channel; one that holds anything else, or doesn't exist, falls back to
// the walk. willAdd, if set, is called with the slot just before the
// channel is written to it, and an error from it stops the write.
func (s *Session) EnsureChannelAt(ctx context.Context, name string, key [meshproto.ChannelKeySize]byte, hint int,
	willAdd func(idx int) error) (idx int, added bool, err error) {
	if key == [meshproto.ChannelKeySize]byte{} {
		return 0, false, errors.New("meshops: a channel needs a key")
	}
	free := -1
	if hint >= 0 && hint <= 255 {
		c, err := s.Channel(ctx, hint)
		var re *RefusedError
		switch {
		case errors.As(err, &re): // not a slot of this node
		case err != nil:
			return 0, false, err
		case c.Key == key:
			return hint, false, nil
		case c.Empty():
			free = hint
		}
	}
	if free < 0 {
		chans, err := s.Channels(ctx)
		if err != nil {
			return 0, false, err
		}
		for _, c := range chans {
			if c.Key == key {
				return c.Index, false, nil
			}
			if free < 0 && c.Empty() {
				free = c.Index
			}
		}
	}
	if free < 0 {
		return 0, false, ErrNoFreeChannel
	}
	if willAdd != nil {
		if err := willAdd(free); err != nil {
			return 0, false, err
		}
	}
	if err := s.SetChannel(ctx, free, name, key); err != nil {
		return free, false, err
	}
	return free, true, nil
}

// SendChannelText has the node send a text message on the channel in a
// slot, stamped at (whole seconds). The node puts its own name in front and
// floods it once; nothing says whether anyone heard it.
func (s *Session) SendChannelText(ctx context.Context, idx int, at time.Time, text string) error {
	if idx < 0 || idx > 255 || text == "" || len(text) > meshproto.MaxGroupText {
		return fmt.Errorf("meshops: channel index %d or a text of %d bytes", idx, len(text))
	}
	f := []byte{cmdSendChannelTxtMsg, 0, byte(idx), 0, 0, 0, 0}
	ts := uint32(at.Unix())
	f[3], f[4], f[5], f[6] = byte(ts), byte(ts>>8), byte(ts>>16), byte(ts>>24)
	// The firmware answers OK; its protocol notes say MSG_SENT. Either is a yes.
	_, err := s.call(ctx, append(f, text...), respOK, respSent)
	return err
}
