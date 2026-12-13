package core

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"time"

	comatproto "github.com/bluesky-social/indigo/api/atproto"
	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/bluesky-social/indigo/atproto/syntax"
	lexutil "github.com/bluesky-social/indigo/lex/util"
	"github.com/ipfs/go-cid"
)

// QueuedIntent is an accepted actor event awaiting an independently durable
// sequence and publication timestamp. It does not assert event-log atomicity.
type QueuedIntent struct {
	DID         syntax.DID
	Sequence    int64
	OperationID string
	Intent      Intent
	Account     *AccountIntent
}

func frameLink(id cid.Cid) *lexutil.LexLink {
	if !id.Defined() {
		return nil
	}
	link := lexutil.LexLink(id)
	return &link
}

func encodeEventFrame(ctx context.Context, queued QueuedIntent, selected Snapshot, at time.Time) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	intent := queued.Intent
	if at.IsZero() || queued.Sequence < 1 || queued.Sequence > 9007199254740991 || queued.DID != selected.DID || !intent.Commit.Equals(selected.Head.Commit) {
		return nil, fmt.Errorf("%w: frame identity (at=%v seq=%d did=%s/%s commit=%s/%s)", ErrInvalid, at, queued.Sequence, queued.DID, selected.DID, intent.Commit, selected.Head.Commit)
	}
	if err := verifyEventCAR(ctx, selected, intent); err != nil {
		return nil, fmt.Errorf("verify event CAR: %w", err)
	}
	var body interface{ MarshalCBOR(io.Writer) error }
	kind := "#commit"
	timestamp := at.UTC().Format(time.RFC3339Nano)
	if intent.Sync {
		kind = "#sync"
		body = &comatproto.SyncSubscribeRepos_Sync{Did: queued.DID.String(), Rev: selected.Head.Rev.String(), Seq: queued.Sequence, Time: timestamp, Blocks: lexutil.LexBytes(intent.CAR)}
	} else {
		commit := &comatproto.SyncSubscribeRepos_Commit{
			Repo: queued.DID.String(), Seq: queued.Sequence, Time: timestamp,
			Commit: lexutil.LexLink(selected.Head.Commit), Rev: selected.Head.Rev.String(), Blocks: lexutil.LexBytes(intent.CAR),
			PrevData: frameLink(intent.PrevData), Rebase: false, TooBig: false,
			Blobs: []lexutil.LexLink{}, Ops: make([]*comatproto.SyncSubscribeRepos_RepoOp, 0, len(intent.Operations)),
		}
		if intent.Since != "" {
			since := intent.Since.String()
			commit.Since = &since
		}
		for _, op := range intent.Operations {
			action := "update"
			if !op.Before.Defined() {
				action = "create"
			} else if !op.After.Defined() {
				action = "delete"
			}
			commit.Ops = append(commit.Ops, &comatproto.SyncSubscribeRepos_RepoOp{Action: action, Path: op.Path, Cid: frameLink(op.After), Prev: frameLink(op.Before)})
		}
		body = commit
	}
	header, err := atdata.MarshalCBOR(map[string]any{"op": int64(1), "t": kind})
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
	return out.Bytes(), ctx.Err()
}
