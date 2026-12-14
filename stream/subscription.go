package stream

import (
	"bytes"
	"context"
	"errors"
	hearth "go.lumeweb.com/hearth/core"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
)

var (
	ErrConsumerTooSlow = errors.New("subscription consumer too slow")
	ErrCursorExpired   = errors.New("subscription cursor expired")
	ErrFutureCursor    = errors.New("subscription cursor ahead of published log")
)

type EventRange struct{ Floor, HighWater int64 }
type StreamFrame struct {
	Sequence int64
	Bytes    []byte
}

// EventReplay is a separate published log; its frames have owned bytes and
// stable sequences. An accepted actor outbox is not itself public replay.
type EventReplay interface {
	Range(context.Context) (EventRange, error)
	ReadAfter(context.Context, int64, int) ([]StreamFrame, error)
}

type SubscribePolicy interface {
	AuthorizeSubscribe(context.Context, hearth.Principal) error
}
type EventWaiter interface {
	Wait(context.Context, int64) error
}
type PollingEventWaiter struct{ Interval time.Duration }

func (w PollingEventWaiter) Wait(ctx context.Context, _ int64) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if w.Interval <= 0 {
		return hearth.ErrInvalid
	}
	timer := time.NewTimer(w.Interval)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

type Subscriber struct {
	source         EventReplay
	policy         SubscribePolicy
	waiter         EventWaiter
	maxLiveBacklog int
}

func NewSubscriber(source EventReplay, policy SubscribePolicy, waiter EventWaiter, maxLiveBacklog int) (*Subscriber, error) {
	if source == nil || policy == nil || waiter == nil || maxLiveBacklog < 1 || maxLiveBacklog > 99 {
		return nil, hearth.ErrInvalid
	}
	return &Subscriber{source: source, policy: policy, waiter: waiter, maxLiveBacklog: maxLiveBacklog}, nil
}

type Subscription struct {
	ctx              context.Context
	cancel           context.CancelFunc
	parent           *Subscriber
	cursor           int64
	openingHighWater int64
	highWater        int64
}

func (s *Subscriber) Open(ctx context.Context, p hearth.Principal, requested *int64) (*Subscription, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s == nil || s.source == nil || s.policy == nil || s.waiter == nil {
		return nil, hearth.ErrInvalid
	}
	if p.Subject != "" {
		if _, err := syntax.ParseDID(p.Subject.String()); err != nil {
			return nil, hearth.ErrDenied
		}
	}
	if requested != nil && (*requested < 0 || *requested > 9007199254740991) {
		return nil, hearth.ErrInvalid
	}
	if err := s.policy.AuthorizeSubscribe(ctx, p); err != nil {
		return nil, err
	}
	rangeNow, err := s.source.Range(ctx)
	if err != nil {
		return nil, err
	}
	if rangeNow.Floor < 0 || rangeNow.HighWater < rangeNow.Floor || rangeNow.HighWater > 9007199254740991 {
		return nil, hearth.ErrInvalid
	}
	cursor := rangeNow.HighWater
	if requested != nil {
		cursor = *requested
	}
	if cursor < rangeNow.Floor {
		return nil, ErrCursorExpired
	}
	if cursor > rangeNow.HighWater {
		return nil, ErrFutureCursor
	}
	work, cancel := context.WithCancel(ctx)
	return &Subscription{ctx: work, cancel: cancel, parent: s, cursor: cursor, openingHighWater: rangeNow.HighWater, highWater: rangeNow.HighWater}, nil
}
func (s *Subscription) Close() error {
	if s != nil && s.cancel != nil {
		s.cancel()
	}
	return nil
}

// Next uses no per-stream producer goroutine. Its caller serializes calls and
// closes on disconnect; a cooperative waiter observes concurrent Close.
func (s *Subscription) Next() (StreamFrame, error) {
	if s == nil || s.parent == nil {
		return StreamFrame{}, hearth.ErrInvalid
	}
	for {
		if err := s.ctx.Err(); err != nil {
			return StreamFrame{}, err
		}
		rangeNow, err := s.parent.source.Range(s.ctx)
		if err != nil {
			return StreamFrame{}, err
		}
		if rangeNow.Floor < 0 || rangeNow.HighWater < rangeNow.Floor || rangeNow.HighWater < s.highWater || rangeNow.HighWater > 9007199254740991 {
			return StreamFrame{}, hearth.ErrInvalid
		}
		if s.cursor < rangeNow.Floor {
			return StreamFrame{}, ErrCursorExpired
		}
		s.highWater = rangeNow.HighWater
		if rangeNow.HighWater > s.openingHighWater && rangeNow.HighWater-max(s.cursor, s.openingHighWater) > int64(s.parent.maxLiveBacklog) {
			return StreamFrame{}, ErrConsumerTooSlow
		}
		if s.cursor < rangeNow.HighWater {
			frames, err := s.parent.source.ReadAfter(s.ctx, s.cursor, 1)
			if err != nil {
				return StreamFrame{}, err
			}
			if len(frames) != 1 || frames[0].Sequence != s.cursor+1 || len(frames[0].Bytes) == 0 || len(frames[0].Bytes)+14 > hearth.MaxEventFrameBytes {
				return StreamFrame{}, hearth.ErrInvalid
			}
			s.cursor = frames[0].Sequence
			return StreamFrame{Sequence: s.cursor, Bytes: bytes.Clone(frames[0].Bytes)}, s.ctx.Err()
		}
		if err = s.parent.waiter.Wait(s.ctx, s.cursor); err != nil {
			return StreamFrame{}, err
		}
	}
}
