package relay

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/dpup/prefab/logging"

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
	// SlotHint is the slot the channel was in last time (ChannelCheck.Slot),
	// looked at first; nil to walk the node's slots.
	SlotHint *int
	// WillAdd, if set, is called with the slot just before the channel is
	// written to a node that doesn't have it, so the caller can record that
	// a removal is owed before anything is on the node. An error from it
	// stops the check with nothing written or sent.
	WillAdd func(slot int) error
	// DidAdd, if set, is called once the node has answered the channel
	// write with OK and before the message is sent, so the caller can record
	// durably that the channel in that slot is ours: a process that dies
	// later in the send must not come back unsure of it. If it returns an
	// error nothing is sent, the slot is written back to empty, and the
	// check fails with that error.
	DidAdd func(slot int) error
	// KeepChannel leaves a channel this call writes on the node instead of
	// taking it off after the send (see SendChannelCheck for what each
	// costs the host). WillAdd is called all the same, and the result has
	// ChannelLeft and ChannelKept: the caller still owes a removal, for the
	// day the checks stop.
	KeepChannel bool
	// Now is the clock the message is stamped by; nil for the relay's.
	Now func() time.Time
}

// ChannelCheck is a channel message a gateway's node was asked to send.
type ChannelCheck struct {
	Gateway string
	Pubkey  string // the sending node
	// Hash is the packet's hash: what any radio that hears it reports
	// (HeardPacket.Hash), whatever path it came by. It is worked out from
	// the node's name, the channel and the message, not read back from the
	// node, which doesn't give it. Empty whenever SendChannelCheck returns
	// an error.
	Hash string
	// ChannelHash is the channel's 1-byte hash (HeardPacket.Channel).
	ChannelHash string
	// SentAt is the time stamped on the message (whole seconds), by the
	// relay's clock, read just before the send command went to the node. The
	// node sends after the firmware's own short delay. Zero on an error.
	SentAt time.Time
	// Slot is the channel slot used, when SlotKnown.
	Slot      int
	SlotKnown bool
	// ChannelAdded says the node didn't have the channel and it was written
	// to an empty slot for this send.
	ChannelAdded bool
	// ChannelLeft says the channel this call added is still on the node, or
	// may be: it was kept on request, taking it off again failed, or the
	// lease ended first. Set on success and on error alike. The caller owes
	// a RemoveChannel on Slot. With ChannelAdded false the write was never
	// answered: the channel may be there, and if it is, nothing tells it
	// from one the host puts in that slot later (RemoveChannel's Confirmed).
	ChannelLeft bool
	// ChannelKept says it was left because KeepChannel asked.
	ChannelKept bool
	// MaybeSent, on an error, says the send command had gone to the node
	// when things went wrong (a timeout, a lease that ended), so the node may
	// have transmitted. MaybeHash and MaybeSentAt are what the packet would
	// be. They are for a log line and for airtime bookkeeping: a check that
	// may not have gone out must not be reported as one that did.
	MaybeSent   bool
	MaybeHash   string
	MaybeSentAt time.Time
}

// ErrNoFreeChannel means the gateway's node doesn't have the channel and has
// no free slot for it. A slot in use is never written.
var ErrNoFreeChannel = meshops.ErrNoFreeChannel

// SendChannelCheck has a gateway's node send one message on a hashtag
// channel, under one lease, and says which packet that is.
//
// A node whose host already has the channel (the same key, under any name)
// sends on it and is left exactly as it was. Otherwise the channel is
// written to an empty slot and the message is sent. Then, by KeepChannel:
//
//   - false (transient): the slot is written back to empty before the lease
//     is given up, so the node never takes in other radios' checks as
//     messages for its host. The cost is two writes per check, and the
//     firmware answers every channel write by deleting and rewriting the
//     node's whole channel file: a node that resets in the middle of one
//     can lose its host's channels.
//   - true (resident): the channel stays. One rewrite of the channel file
//     for the write, and one more the day it is removed. The cost is that the node decrypts every check any other radio
//     sends on the channel into its 16-entry offline message queue, which
//     can push out the host's own unread channel messages, and tells the
//     host's app a message is waiting each time.
//
// Either way the caller owes a removal while ChannelLeft is set (the slot
// could not be emptied, or was kept): RemoveChannel.
//
// One packet is transmitted (a flood, which repeaters carry on). Nothing is
// transmitted when it returns an error and MaybeSent is false (ErrBusy, an
// *UnavailableError, ErrNoFreeChannel, a refusal by the node). On every
// error Hash is empty and SentAt zero, so a check that may not have gone
// out is never taken for one that did; MaybeSent tells a certain "no" from
// "unknown".
func (r *Relay) SendChannelCheck(ctx context.Context, req ChannelCheckRequest) (ChannelCheck, error) {
	res := ChannelCheck{Gateway: req.Gateway}
	key, err := meshproto.HashtagChannelKey(req.Channel)
	if err != nil {
		return res, err
	}
	res.ChannelHash = hex.EncodeToString([]byte{meshproto.ChannelHash(key)})
	hint := -1
	if req.SlotHint != nil {
		hint = *req.SlotHint
	}
	now := req.Now
	if now == nil {
		now = r.now
	}
	sent := false
	err = r.Use(ctx, LeaseRequest{Gateway: req.Gateway, Client: req.Client, Role: RoleAgent, Priority: req.Priority},
		func(ctx context.Context, s *meshops.Session) error {
			self, err := s.AppStart(ctx, "sierra-relay")
			if err != nil {
				return err
			}
			res.Pubkey = self.Pubkey
			// The firmware puts the name's own bytes in front of the text,
			// valid UTF-8 or not, so the packet is built from those.
			name := string(self.RawName)
			// Before anything is written to the node: a message the hash
			// can't be worked out for is not sent.
			if _, err := meshproto.GroupTextHash(key, 0, name, req.Text); err != nil {
				return err
			}
			idx, added, err := s.EnsureChannelAt(ctx, req.Channel, key, hint, func(slot int) error {
				res.Slot, res.SlotKnown = slot, true
				if req.WillAdd != nil {
					if err := req.WillAdd(slot); err != nil {
						return err
					}
				}
				// Whether the write lands is not known until the node
				// answers, so the channel counts as left from here.
				res.ChannelLeft = true
				logging.Infow(r.ctx, "Channel check: writing the check channel to an empty slot for one send",
					"gateway", req.Gateway, "slot", slot, "channel", req.Channel)
				return nil
			})
			var refused *meshops.RefusedError
			if err != nil {
				if errors.As(err, &refused) {
					res.ChannelLeft = false // the node said no: nothing was written
				}
				return err
			}
			res.Slot, res.SlotKnown, res.ChannelAdded = idx, true, added
			if added && req.DidAdd != nil {
				if err := req.DidAdd(idx); err != nil {
					if cerr := s.ClearChannel(ctx, idx); cerr != nil {
						logging.Warnw(r.ctx, "Channel check: the check channel could not be taken off the node again; a removal is owed",
							"gateway", req.Gateway, "slot", idx, "channel", req.Channel, "error", cerr)
					} else {
						res.ChannelLeft = false
					}
					return fmt.Errorf("relay: recording the channel write: %w", err)
				}
			}
			// Stamped after the channel work, which can take a walk over 40
			// slots, and just before the command.
			at := now().Truncate(time.Second)
			hash, _ := meshproto.GroupTextHash(key, uint32(at.Unix()), name, req.Text)
			res.MaybeSent, res.MaybeHash, res.MaybeSentAt = true, hash, at
			sendErr := s.SendChannelText(ctx, idx, at, req.Text)
			if sendErr == nil {
				sent = true
				res.MaybeSent, res.MaybeHash, res.MaybeSentAt = false, "", time.Time{}
				res.Hash, res.SentAt = hash, at
			} else if errors.As(sendErr, &refused) {
				res.MaybeSent, res.MaybeHash, res.MaybeSentAt = false, "", time.Time{}
			}
			if added && req.KeepChannel {
				res.ChannelKept = true
			} else if added {
				// The packet is already built and queued in the node; taking
				// the channel off again doesn't stop it.
				if err := s.ClearChannel(ctx, idx); err != nil {
					logging.Warnw(r.ctx, "Channel check: the check channel could not be taken off the node again; a removal is owed",
						"gateway", req.Gateway, "slot", idx, "channel", req.Channel, "error", err)
				} else {
					res.ChannelLeft = false
				}
			}
			return sendErr
		})
	if res.ChannelLeft && !res.ChannelAdded {
		// The write was never answered: logged here, since the lease is gone.
		logging.Warnw(r.ctx, "Channel check: the check channel may be on the node; a removal is owed",
			"gateway", req.Gateway, "slot", res.Slot, "channel", req.Channel)
	}
	if sent {
		// The node took the send. A lease that ended after that (while the
		// channel was being taken off) doesn't unsend it.
		return res, nil
	}
	res.Hash, res.SentAt = "", time.Time{}
	if err == nil {
		err = errors.New("relay: the channel check was not sent")
	}
	return res, err
}

// ChannelRemoveRequest asks for a hashtag channel that an earlier
// SendChannelCheck left on a node (ChannelCheck.ChannelLeft) to be taken off.
type ChannelRemoveRequest struct {
	Gateway  string
	Client   string
	Priority int
	Channel  string
	Slot     int // ChannelCheck.Slot of the call that left it
	// Pubkey is the node the channel was left on (ChannelCheck.Pubkey).
	// If the gateway now has another node, nothing is read or written and
	// the error matches ErrWrongNode: on a different radio the same slot
	// holding the same channel would be its host's own.
	Pubkey string
	// Confirmed says the node answered OK when the channel was written
	// (ChannelCheck.ChannelAdded). Without it the slot is only read: if it
	// holds the channel, that may be the write that was never answered or
	// one the host made since, and a host's channel is never cleared on a
	// guess. The answer then has Present and Removed false.
	Confirmed bool
}

// ErrWrongNode means the gateway's node is not the one a removal was asked
// for. The removal is still owed, on whichever gateway has that node.
var ErrWrongNode = errors.New("relay: the gateway has a different node")

// ChannelRemoval is what RemoveChannel found.
type ChannelRemoval struct {
	Pubkey string // the node
	// Removed says the slot held the channel and is now empty. False with a
	// nil error means nothing was written: the slot didn't hold it (it was
	// never written, or someone has changed the slot since), or it does
	// (Present) and the request was not Confirmed.
	Removed bool
	// Present says the slot holds the channel's key and was left alone.
	Present bool
}

// RemoveChannel empties one slot of a gateway's node, under a lease, if and
// only if the node is the one named, the slot holds the hashtag channel's
// key, and the write that put it there was Confirmed. Nothing is transmitted. An
// error means the slot could not be read or written and the removal is
// still owed.
func (r *Relay) RemoveChannel(ctx context.Context, req ChannelRemoveRequest) (ChannelRemoval, error) {
	var res ChannelRemoval
	key, err := meshproto.HashtagChannelKey(req.Channel)
	if err != nil {
		return res, err
	}
	done := false
	err = r.Use(ctx, LeaseRequest{Gateway: req.Gateway, Client: req.Client, Role: RoleAgent, Priority: req.Priority},
		func(ctx context.Context, s *meshops.Session) error {
			self, err := s.AppStart(ctx, "sierra-relay")
			if err != nil {
				return err
			}
			res.Pubkey = self.Pubkey
			if req.Pubkey != "" && self.Pubkey != req.Pubkey {
				return ErrWrongNode
			}
			c, err := s.Channel(ctx, req.Slot)
			// Only "no such slot" says the channel isn't there. Any other
			// refusal says nothing about the slot, and the removal stays owed.
			var refused *meshops.RefusedError
			if errors.As(err, &refused) && refused.Code == meshops.ErrCodeNotFound {
				done = true
				return nil
			}
			if err != nil {
				return err
			}
			if c.Key != key {
				done = true
				return nil
			}
			if !req.Confirmed {
				done, res.Present = true, true
				logging.Warnw(r.ctx, "Channel check: a slot holds the check channel and the write that may have put it there was never answered; left alone",
					"gateway", req.Gateway, "slot", req.Slot, "channel", req.Channel)
				return nil
			}
			if err := s.ClearChannel(ctx, req.Slot); err != nil {
				return err
			}
			done, res.Removed = true, true
			logging.Infow(r.ctx, "Channel check: took the check channel off the node",
				"gateway", req.Gateway, "slot", req.Slot, "channel", req.Channel)
			return nil
		})
	if done {
		return res, nil
	}
	if err == nil {
		err = errors.New("relay: the channel was not removed")
	}
	return ChannelRemoval{}, err
}
