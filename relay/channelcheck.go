package relay

import (
	"context"
	"encoding/hex"
	"time"

	"github.com/sierragridteam/sierra-meshrelay/meshops"
	"github.com/sierragridteam/sierra-meshrelay/meshproto"
)

// ChannelCheckRequest asks a gateway's node to send one text message on a
// hashtag channel, so that whoever listens elsewhere can tell whether it
// arrived.
type ChannelCheckRequest struct {
	Gateway  string
	Client   string // the lease's client name
	Priority int    // PriorityBackground for a scheduled check
	// Channel is the hashtag channel, "#" included. Its key comes from the
	// name, so anyone can read it: Text must hold nothing private.
	Channel string
	// Text is the message. The node puts its own name in front.
	Text string
}

// ChannelCheck is a channel message a gateway's node was asked to send.
type ChannelCheck struct {
	Gateway string
	Pubkey  string // the sending node
	// Hash is the packet's hash: what any radio that hears it reports
	// (HeardPacket.Hash), whatever path it came by. It is worked out from
	// the node's name, the channel and the message, not read back from the
	// node, which doesn't give it.
	Hash string
	// ChannelHash is the channel's 1-byte hash (HeardPacket.Channel).
	ChannelHash string
	// SentAt is the time stamped on the message (whole seconds), by the
	// relay's clock: about when the node took it. The node sends it after
	// the firmware's own short delay.
	SentAt time.Time
	// ChannelAdded says the channel was put on the node for this check: it
	// took a free channel slot and stays there.
	ChannelAdded bool
}

// ErrNoFreeChannel means the gateway's node doesn't have the channel and has
// no free slot for it. A slot in use is never written.
var ErrNoFreeChannel = meshops.ErrNoFreeChannel

// SendChannelCheck has a gateway's node send one message on a hashtag
// channel, under a lease, and says which packet that is. The channel is
// added to the node's first free slot if it isn't there. One packet is
// transmitted (a flood, which repeaters carry on); nothing is transmitted
// when it returns an error from before the send (ErrBusy, an
// *UnavailableError, ErrNoFreeChannel). An error matching ErrLeaseEnded
// leaves it unknown whether the node sent; Hash is empty on every error, so
// a check that may not have gone out is never taken for one that did.
func (r *Relay) SendChannelCheck(ctx context.Context, req ChannelCheckRequest) (ChannelCheck, error) {
	res := ChannelCheck{Gateway: req.Gateway}
	key, err := meshproto.HashtagChannelKey(req.Channel)
	if err != nil {
		return res, err
	}
	res.ChannelHash = hex.EncodeToString([]byte{meshproto.ChannelHash(key)})
	err = r.Use(ctx, LeaseRequest{Gateway: req.Gateway, Client: req.Client, Role: RoleAgent, Priority: req.Priority},
		func(ctx context.Context, s *meshops.Session) error {
			self, err := s.AppStart(ctx, "sierra-relay")
			if err != nil {
				return err
			}
			res.Pubkey = self.Pubkey
			at := r.now().Truncate(time.Second)
			// Before anything is written to the node: a message the hash
			// can't be worked out for is not sent.
			hash, err := meshproto.GroupTextHash(key, uint32(at.Unix()), self.Name, req.Text)
			if err != nil {
				return err
			}
			idx, added, err := s.EnsureChannel(ctx, req.Channel, key)
			if err != nil {
				return err
			}
			res.ChannelAdded = added
			if err := s.SendChannelText(ctx, idx, at, req.Text); err != nil {
				return err
			}
			res.Hash, res.SentAt = hash, at
			return nil
		})
	return res, err
}
