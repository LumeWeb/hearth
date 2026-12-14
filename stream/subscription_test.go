package stream

import (
	"context"
	"errors"
	"testing"
	"time"

	hearth "go.lumeweb.com/hearth/core"
)

type replayFixture struct {
	floor  int64
	frames []StreamFrame
}

func (r *replayFixture) Range(context.Context) (EventRange, error) {
	return EventRange{Floor: r.floor, HighWater: int64(len(r.frames))}, nil
}
func (r *replayFixture) ReadAfter(_ context.Context, cursor int64, limit int) ([]StreamFrame, error) {
	if limit != 1 {
		return nil, hearth.ErrInvalid
	}
	for _, frame := range r.frames {
		if frame.Sequence > cursor {
			return []StreamFrame{frame}, nil
		}
	}
	return []StreamFrame{}, nil
}
func (r *replayFixture) append() {
	r.frames = append(r.frames, StreamFrame{Sequence: int64(len(r.frames) + 1), Bytes: []byte{1, 2, 3}})
}

type allowSubscribe struct{}

func (allowSubscribe) AuthorizeSubscribe(context.Context, hearth.Principal) error { return nil }

func TestPublishedReplayCursorAndLiveBacklog(t *testing.T) {
	ctx := context.Background()
	log := &replayFixture{}
	log.append()
	log.append()
	subscriber, err := NewSubscriber(log, allowSubscribe{}, PollingEventWaiter{Interval: time.Millisecond}, 1)
	if err != nil {
		t.Fatal(err)
	}
	cursor := int64(0)
	stream, err := subscriber.Open(ctx, hearth.Principal{}, &cursor)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := stream.Close(); err != nil {
			t.Errorf("close replay stream: %v", err)
		}
	}()
	for i := int64(1); i <= 2; i++ {
		frame, e := stream.Next()
		if e != nil || frame.Sequence != i || len(frame.Bytes) == 0 {
			t.Fatalf("ordered replay %d: %+v %v", i, frame, e)
		}
		frame.Bytes[0] ^= 0xff
		if log.frames[i-1].Bytes[0] != 1 {
			t.Fatal("replay frame aliases durable source")
		}
	}
	future := int64(3)
	if _, err = subscriber.Open(ctx, hearth.Principal{}, &future); !errors.Is(err, ErrFutureCursor) {
		t.Fatalf("future cursor accepted: %v", err)
	}
	live, err := subscriber.Open(ctx, hearth.Principal{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := live.Close(); err != nil {
			t.Errorf("close live stream: %v", err)
		}
	}()
	log.append()
	frame, err := live.Next()
	if err != nil || frame.Sequence != 3 {
		t.Fatalf("live published frame missing: %+v %v", frame, err)
	}
	log.append()
	log.append()
	if _, err = live.Next(); !errors.Is(err, ErrConsumerTooSlow) {
		t.Fatalf("unbounded live lag accepted: %v", err)
	}
	log.floor = 4
	if _, err = subscriber.Open(ctx, hearth.Principal{}, &cursor); !errors.Is(err, ErrCursorExpired) {
		t.Fatalf("expired cursor accepted: %v", err)
	}
}
