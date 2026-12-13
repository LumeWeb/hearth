package core

import (
	"context"
	"errors"
	"testing"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
)

type denyAcceptedHead struct{ Authority }

func (denyAcceptedHead) Accept(context.Context, cid.Cid, Snapshot, Intent, RequestToken) error {
	return ErrDenied
}

type replyCanceledAfterCommit struct{ Authority }

func (a replyCanceledAfterCommit) Accept(ctx context.Context, expected cid.Cid, next Snapshot, intent Intent, token RequestToken) error {
	if err := a.Authority.Accept(ctx, expected, next, intent, token); err != nil {
		return err
	}
	return context.Canceled
}

func TestFailedActorCASCannotPublishStagedImmutableOrphans(t *testing.T) {
	ctx := context.Background()
	r, blocks, actor, signer := newSignedFixture(t)
	initial, err := r.Initialize(ctx, "3jqfcqzm3fo2j")
	if err != nil {
		t.Fatal(err)
	}
	blocks.mu.Lock()
	before := len(blocks.data)
	blocks.mu.Unlock()
	denied, err := NewRepository("did:example:alice", blocks, denyAcceptedHead{actor}, signer)
	if err != nil {
		t.Fatal(err)
	}
	input := Mutation{ID: "rejected-once", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: postRecord("orphan")}}}
	if _, err = denied.Apply(ctx, input); !errors.Is(err, ErrDenied) {
		t.Fatalf("acceptance failure ignored: %v", err)
	}
	blocks.mu.Lock()
	after := len(blocks.data)
	blocks.mu.Unlock()
	current, err := actor.Current(ctx)
	if err != nil || current.Head != initial.Head || len(actor.intents) != 1 || after != before {
		t.Fatalf("failed acceptance changed actor or leaked staged blocks: %+v %v before=%d after=%d", current, err, before, after)
	}
	if _, err = actor.Accepted(ctx, input.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("failed acceptance left a receipt: %v", err)
	}
	if _, err = r.Apply(ctx, input); err != nil {
		t.Fatalf("valid retry after rejection failed: %v", err)
	}
}

func TestLateCancellationReplyReconcilesOriginalReceipt(t *testing.T) {
	ctx := context.Background()
	r, blocks, actor, signer := newSignedFixture(t)
	if _, err := r.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	ambiguous, err := NewRepository("did:example:alice", blocks, replyCanceledAfterCommit{actor}, signer)
	if err != nil {
		t.Fatal(err)
	}
	input := Mutation{ID: "canceled-after-commit", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: postRecord("committed")}}}
	if _, err = ambiguous.Apply(ctx, input); !errors.Is(err, context.Canceled) {
		t.Fatalf("ambiguous committed cancellation not reported: %v", err)
	}
	accepted, err := actor.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	original, err := r.Apply(ctx, input)
	if err != nil || original.Snapshot.Head != accepted.Head || len(actor.intents) != 2 {
		t.Fatalf("canceled committed reply not recovered: %+v %v intents=%d", original, err, len(actor.intents))
	}
}

type plainBlocks struct{ Blocks }

func TestFailedApplyWritesNothingToStoreWithoutDelete(t *testing.T) {
	ctx := context.Background()
	r, blocks, actor, signer := newSignedFixture(t)
	initial, err := r.Initialize(ctx, "3jqfcqzm3fo2j")
	if err != nil {
		t.Fatal(err)
	}
	plain := plainBlocks{Blocks: blocks}
	denied, err := NewRepository("did:example:alice", plain, denyAcceptedHead{actor}, signer)
	if err != nil {
		t.Fatal(err)
	}
	blocks.mu.Lock()
	before := len(blocks.data)
	blocks.mu.Unlock()
	input := Mutation{ID: "plain-rejected", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: postRecord("no-delete")}}}
	if _, err = denied.Apply(ctx, input); !errors.Is(err, ErrDenied) {
		t.Fatalf("acceptance failure ignored: %v", err)
	}
	blocks.mu.Lock()
	after := len(blocks.data)
	blocks.mu.Unlock()
	current, err := actor.Current(ctx)
	if err != nil || current.Head != initial.Head || after != before {
		t.Fatalf("failed acceptance leaked blocks without a deleter: head=%v before=%d after=%d", current.Head, before, after)
	}
}

func TestSuccessfulApplyFlushesOverlayWithoutDelete(t *testing.T) {
	ctx := context.Background()
	_, blocks, actor, signer := newSignedFixture(t)
	plain := plainBlocks{Blocks: blocks}
	repo, err := NewRepository("did:example:alice", plain, actor, signer)
	if err != nil {
		t.Fatal(err)
	}
	blocks.mu.Lock()
	before := len(blocks.data)
	blocks.mu.Unlock()
	if _, err = repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	if _, err = repo.Apply(ctx, Mutation{ID: "plain-write", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: postRecord("flushed")}}}); err != nil {
		t.Fatal(err)
	}
	blocks.mu.Lock()
	after := len(blocks.data)
	blocks.mu.Unlock()
	if after <= before {
		t.Fatalf("successful overlay write persisted no blocks: before=%d after=%d", before, after)
	}
	if _, err = repo.GetRecord(ctx, "app.bsky.feed.post/3jqfcqzm3fo2k"); err != nil {
		t.Fatalf("flushed record unreadable: %v", err)
	}
	if _, err = repo.Export(ctx); err != nil {
		t.Fatalf("flushed export: %v", err)
	}
}

type cancelOnAccept struct {
	Authority
	cancel context.CancelFunc
}

func (a cancelOnAccept) Accept(ctx context.Context, previous cid.Cid, next Snapshot, intent Intent, token RequestToken) error {
	a.cancel()
	return a.Authority.Accept(ctx, previous, next, intent, token)
}

func TestAcceptedOverlayFlushesPastRequestCancellation(t *testing.T) {
	ctx := context.Background()
	_, blocks, actor, signer := newSignedFixture(t)
	plain := plainBlocks{Blocks: blocks}
	repo, err := NewRepository("did:example:alice", plain, actor, signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	cancelCtx, cancel := context.WithCancel(ctx)
	defer cancel()
	cancelRepo, err := NewRepository("did:example:alice", plain, cancelOnAccept{Authority: actor, cancel: cancel}, signer)
	if err != nil {
		t.Fatal(err)
	}
	head, err := repo.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rev := syntax.NewTIDFromInteger(head.Rev.Integer() + 1000)
	if _, err = cancelRepo.Apply(cancelCtx, Mutation{ID: "cancel-after-accept", Rev: rev, Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/" + rev.String(), Record: postRecord("durable")}}}); err != nil {
		t.Fatal(err)
	}
	if _, err = cancelRepo.GetRecord(ctx, "app.bsky.feed.post/"+rev.String()); err != nil {
		t.Fatalf("accepted write was not flushed after cancellation: %v", err)
	}
	if _, err = cancelRepo.Export(ctx); err != nil {
		t.Fatalf("accepted write export after cancellation: %v", err)
	}
}

func TestAmbiguousApplyFlushesOverlayWithoutDelete(t *testing.T) {
	ctx := context.Background()
	_, blocks, actor, signer := newSignedFixture(t)
	plain := plainBlocks{Blocks: blocks}
	base, err := NewRepository("did:example:alice", plain, actor, signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = base.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	ambiguous, err := NewRepository("did:example:alice", plain, replyCanceledAfterCommit{actor}, signer)
	if err != nil {
		t.Fatal(err)
	}
	head, err := base.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rev := syntax.NewTIDFromInteger(head.Rev.Integer() + 1000)
	input := Mutation{ID: "ambiguous-overlay", Rev: rev, Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/" + rev.String(), Record: postRecord("ambiguous")}}}
	if _, err = ambiguous.Apply(ctx, input); !errors.Is(err, context.Canceled) {
		t.Fatalf("ambiguous acceptance not reported: %v", err)
	}
	if _, err = ambiguous.GetRecord(ctx, "app.bsky.feed.post/"+rev.String()); err != nil {
		t.Fatalf("accepted ambiguous overlay lost: %v", err)
	}
	if _, err = ambiguous.Export(ctx); err != nil {
		t.Fatalf("accepted ambiguous export: %v", err)
	}
}

func TestAmbiguousGenesisFlushesOverlayWithoutDelete(t *testing.T) {
	ctx := context.Background()
	_, blocks, actor, signer := newSignedFixture(t)
	ambiguous, err := NewRepository("did:example:alice", plainBlocks{Blocks: blocks}, replyCanceledAfterCommit{actor}, signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = ambiguous.Initialize(ctx, "3jqfcqzm3fo2j"); !errors.Is(err, context.Canceled) {
		t.Fatalf("ambiguous genesis not reported: %v", err)
	}
	if _, err = ambiguous.Export(ctx); err != nil {
		t.Fatalf("accepted ambiguous genesis export: %v", err)
	}
}
