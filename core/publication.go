package core

import (
	"context"

	"github.com/bluesky-social/indigo/atproto/syntax"
)

// Account intents are accepted in the actor authority's lifecycle transaction,
// not synthesized from whatever status happens to be current at publication.
type AccountIntent struct {
	Phase AccountPhase `json:"phase"`
}

func (event QueuedIntent) ValidKind() bool {
	if event.OperationID == "" || event.Sequence < 1 {
		return false
	}
	if event.Account == nil {
		return event.Intent.Commit.Defined()
	}
	if event.Account.Phase != AccountActive && event.Account.Phase != AccountDeactivated {
		return false
	}
	intent := event.Intent
	return !intent.Commit.Defined() && !intent.Previous.Defined() && !intent.PrevData.Defined() && intent.Since == "" && len(intent.Operations) == 0 && len(intent.CAR) == 0 && !intent.Sync
}

// Outbox reads the oldest unacknowledged accepted intent from the actor
// authority. Acknowledge ties sequence, DID and event to the same receipt.
type Outbox interface {
	Next(context.Context) (QueuedIntent, bool, error)
	Acknowledge(context.Context, QueuedIntent, string) error
}

// The event sink is an independently durable, idempotent log. It must return
// the original receipt when a committed append's reply was lost.
type EventSink interface {
	Append(context.Context, QueuedIntent) (string, error)
}

type Publication struct {
	Published bool
	Receipt   string
}
type Publisher struct {
	outbox Outbox
	sink   EventSink
}

func NewPublisher(outbox Outbox, sink EventSink) (*Publisher, error) {
	if outbox == nil || sink == nil {
		return nil, ErrInvalid
	}
	return &Publisher{outbox: outbox, sink: sink}, nil
}

func checkPublishable(event QueuedIntent) error {
	if _, err := syntax.ParseDID(event.DID.String()); err != nil || !event.ValidKind() {
		return ErrInvalid
	}
	if event.Account != nil {
		return nil
	}
	intent := event.Intent
	if !intent.Previous.Defined() {
		if intent.Since != "" || intent.PrevData.Defined() || len(intent.Operations) != 0 {
			return ErrInvalid
		}
	} else if _, err := syntax.ParseTID(intent.Since.String()); err != nil || !intent.PrevData.Defined() {
		return ErrInvalid
	}
	for index, op := range intent.Operations {
		if _, _, err := syntax.ParseRepoPath(op.Path); err != nil || !op.Before.Defined() && !op.After.Defined() || index > 0 && intent.Operations[index-1].Path >= op.Path {
			return ErrInvalid
		}
	}
	return nil
}

// PublishOne never claims success until the separately durable sink's receipt
// is acknowledged by the actor outbox. An append error may still mean append
// committed, and a retry must reuse the same accepted identity.
func (p *Publisher) PublishOne(ctx context.Context) (Publication, error) {
	if err := ctx.Err(); err != nil {
		return Publication{}, err
	}
	if p == nil || p.outbox == nil || p.sink == nil {
		return Publication{}, ErrInvalid
	}
	event, found, err := p.outbox.Next(ctx)
	if err != nil {
		return Publication{}, err
	}
	if err = ctx.Err(); err != nil {
		return Publication{}, err
	}
	if !found {
		return Publication{}, nil
	}
	if err = checkPublishable(event); err != nil {
		return Publication{}, err
	}
	receipt, err := p.sink.Append(ctx, event)
	result := Publication{Receipt: receipt}
	if err != nil {
		return result, err
	}
	if receipt == "" || len(receipt) > 256 {
		return result, ErrInvalid
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	if err = p.outbox.Acknowledge(ctx, event, receipt); err != nil {
		return result, err
	}
	if err = ctx.Err(); err != nil {
		return result, err
	}
	result.Published = true
	return result, nil
}
