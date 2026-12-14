package stream

import (
	"context"
	"errors"
	"testing"
	"time"

	hearth "go.lumeweb.com/hearth/core"
)

type publishedAccountOutbox struct {
	pending      hearth.QueuedIntent
	acknowledged bool
}

func (o *publishedAccountOutbox) Next(context.Context) (hearth.QueuedIntent, bool, error) {
	return o.pending, !o.acknowledged, nil
}
func (o *publishedAccountOutbox) Acknowledge(_ context.Context, event hearth.QueuedIntent, receipt string) error {
	if receipt != "account-receipt" || event.Sequence != o.pending.Sequence || event.OperationID != o.pending.OperationID {
		return hearth.ErrConflict
	}
	o.acknowledged = true
	return nil
}

type retainedAccountReplay struct {
	replayFixture
	loseFirstReply bool
}

func (s *retainedAccountReplay) Append(_ context.Context, event hearth.QueuedIntent) (string, error) {
	if !event.ValidKind() || event.Account == nil || event.Sequence < 1 {
		return "", hearth.ErrInvalid
	}
	if int64(len(s.frames)) < event.Sequence {
		if event.Sequence != int64(len(s.frames))+1 {
			return "", hearth.ErrConflict
		}
		s.frames = append(s.frames, StreamFrame{Sequence: event.Sequence, Bytes: []byte{1, 2, 3}})
	}
	if s.loseFirstReply {
		s.loseFirstReply = false
		return "account-receipt", errors.New("durable append succeeded but reply was lost")
	}
	return "account-receipt", nil
}

func TestPublisherRetryReplaysOneAcceptedAccountEventAcrossPackageBoundary(t *testing.T) {
	ctx := context.Background()
	outbox := &publishedAccountOutbox{pending: hearth.QueuedIntent{
		DID: "did:example:alice", Sequence: 1, OperationID: "acct:1",
		Account: &hearth.AccountIntent{Phase: hearth.AccountDeactivated},
	}}
	log := &retainedAccountReplay{loseFirstReply: true}
	publisher, err := hearth.NewPublisher(outbox, log)
	if err != nil {
		t.Fatal(err)
	}
	first, err := publisher.PublishOne(ctx)
	if err == nil || first.Published || len(log.frames) != 1 || outbox.acknowledged {
		t.Fatalf("lost append reply claimed publication: %+v %v", first, err)
	}
	second, err := publisher.PublishOne(ctx)
	if err != nil || !second.Published || !outbox.acknowledged || len(log.frames) != 1 || second.Receipt != first.Receipt {
		t.Fatalf("retry duplicated or lost event: %+v %v", second, err)
	}
	cursor := int64(0)
	subscriber, err := NewSubscriber(log, allowSubscribe{}, PollingEventWaiter{Interval: time.Millisecond}, 1)
	if err != nil {
		t.Fatal(err)
	}
	stream, err := subscriber.Open(ctx, hearth.Principal{}, &cursor)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := stream.Close(); err != nil {
			t.Errorf("close replay stream: %v", err)
		}
	}()
	frame, err := stream.Next()
	if err != nil || frame.Sequence != 1 || len(frame.Bytes) != 3 {
		t.Fatalf("published account event not replayed exactly once: %+v %v", frame, err)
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
	for seq := int64(2); seq <= 3; seq++ {
		outbox.pending = hearth.QueuedIntent{DID: "did:example:alice", Sequence: seq, OperationID: "acct:next", Account: &hearth.AccountIntent{Phase: hearth.AccountActive}}
		outbox.acknowledged = false
		published, err := publisher.PublishOne(ctx)
		if err != nil || !published.Published {
			t.Fatalf("subsequent account transition not published: %+v %v", published, err)
		}
	}
	if _, err := live.Next(); !errors.Is(err, ErrConsumerTooSlow) {
		t.Fatalf("unbounded lag after published transitions: %v", err)
	}
}
