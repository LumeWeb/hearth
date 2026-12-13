package core

import (
	"bytes"
	"context"
	"errors"
	"time"

	comatproto "github.com/bluesky-social/indigo/api/atproto"
	"github.com/bluesky-social/indigo/atproto/atdata"
)

type EventFrameEncoder interface {
	Encode(context.Context, QueuedIntent, time.Time) ([]byte, error)
}

type EventEncoder struct{ repo *Repository }

func NewEventEncoder(repo *Repository) (*EventEncoder, error) {
	if repo == nil || repo.authority == nil {
		return nil, ErrInvalid
	}
	return &EventEncoder{repo: repo}, nil
}

// Encoding uses the accepted receipt, not the mutable current head, actor
// phase or current signing key. Stable publication timestamp belongs to the
// separately durable sink when it first appends the event.
func (e *EventEncoder) Encode(ctx context.Context, event QueuedIntent, at time.Time) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if e == nil || e.repo == nil || event.DID != e.repo.did || !event.ValidKind() {
		return nil, ErrInvalid
	}
	if event.Account != nil {
		reader, ok := e.repo.authority.(interface {
			AcceptedAccount(context.Context, string) (AccountPhase, error)
		})
		if !ok {
			return nil, ErrInvalid
		}
		phase, err := reader.AcceptedAccount(ctx, event.OperationID)
		if err != nil {
			return nil, err
		}
		if phase != event.Account.Phase {
			return nil, ErrConflict
		}
		return encodeAccountFrame(event, at)
	}
	receipt, err := e.repo.authority.Accepted(ctx, event.OperationID)
	if errors.Is(err, ErrNotFound) {
		imports, ok := e.repo.authority.(ImportAcceptor)
		if !ok {
			return nil, err
		}
		imported, readErr := imports.AcceptedImport(ctx, event.OperationID)
		if readErr != nil {
			return nil, readErr
		}
		if imported.Validate() != nil || imported.Token.ID != event.OperationID || imported.Snapshot.DID != event.DID || !imported.Snapshot.Head.Commit.Equals(event.Intent.Commit) || !event.Intent.Sync || len(event.Intent.Operations) != 0 {
			return nil, ErrConflict
		}
		return encodeEventFrame(ctx, event, imported.Snapshot, at)
	}
	if err != nil {
		return nil, err
	}
	if receipt.Token.ID != event.OperationID || receipt.Snapshot.DID != event.DID || !receipt.Snapshot.Head.Commit.Equals(event.Intent.Commit) {
		return nil, ErrConflict
	}
	return encodeEventFrame(ctx, event, receipt.Snapshot, at)
}

func encodeAccountFrame(event QueuedIntent, at time.Time) ([]byte, error) {
	if event.Account == nil || !event.ValidKind() || at.IsZero() || event.Sequence > 9007199254740991 {
		return nil, ErrInvalid
	}
	var status *string
	if event.Account.Phase == AccountDeactivated {
		state := "deactivated"
		status = &state
	}
	body := &comatproto.SyncSubscribeRepos_Account{
		Did: event.DID.String(), Seq: event.Sequence, Time: at.UTC().Format(time.RFC3339Nano),
		Active: event.Account.Phase == AccountActive, Status: status,
	}
	header, err := atdata.MarshalCBOR(map[string]any{"op": int64(1), "t": "#account"})
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	if _, err = out.Write(header); err != nil {
		return nil, err
	}
	if err = body.MarshalCBOR(&out); err != nil {
		return nil, err
	}
	if out.Len()+14 > maxEventFrameBytes {
		return nil, ErrTooLarge
	}
	return out.Bytes(), nil
}
