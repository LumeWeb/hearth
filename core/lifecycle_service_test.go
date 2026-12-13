package core

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
)

type lifecycleGrant struct {
	owner, published     bool
	checks, publications int
}

func (p *lifecycleGrant) AuthorizeOwner(context.Context, Principal, syntax.DID) error {
	p.checks++
	if !p.owner {
		return ErrDenied
	}
	return nil
}
func (p *lifecycleGrant) VerifyPublishedIdentity(context.Context, syntax.DID) error {
	p.publications++
	if !p.published {
		return ErrDenied
	}
	return nil
}

func TestInactiveActorRejectsWritesInsideSharedAuthorityAndReactivationChecksIdentity(t *testing.T) {
	ctx := context.Background()
	r, _, actor, _ := newSignedFixture(t)
	initial, err := r.Initialize(ctx, "3jqfcqzm3fo2j")
	if err != nil {
		t.Fatal(err)
	}
	grant := &lifecycleGrant{}
	service, err := NewLifecycleService(r, grant)
	if err != nil {
		t.Fatal(err)
	}
	owner := Principal{Subject: "did:example:alice", Proof: "live-owner"}
	if err = service.Deactivate(ctx, Principal{Subject: "did:example:bob", Proof: "foreign"}); !errors.Is(err, ErrDenied) || grant.checks != 0 {
		t.Fatalf("foreign lifecycle call reached owner policy: %v", err)
	}
	if err = service.Deactivate(ctx, owner); !errors.Is(err, ErrDenied) {
		t.Fatalf("revoked owner deactivated actor: %v", err)
	}
	grant.owner = true
	if err = service.Deactivate(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if err = service.Deactivate(ctx, owner); err != nil {
		t.Fatalf("repeat deactivation not idempotent: %v", err)
	}
	phase, err := service.Status(ctx, owner)
	if err != nil || phase != AccountDeactivated {
		t.Fatalf("unexpected inactive status: %s %v", phase, err)
	}
	if _, err = r.Apply(ctx, Mutation{ID: "inactive-write", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: postRecord("hidden")}}}); !errors.Is(err, ErrDenied) {
		t.Fatalf("inactive actor accepted signed write: %v", err)
	}
	if err = service.Reactivate(ctx, owner); !errors.Is(err, ErrDenied) {
		t.Fatalf("unpublished actor reactivated: %v", err)
	}
	grant.published = true
	if err = service.Reactivate(ctx, owner); err != nil {
		t.Fatal(err)
	}
	if err = service.Reactivate(ctx, owner); err != nil {
		t.Fatalf("repeat reactivation not idempotent: %v", err)
	}
	if _, err = r.Apply(ctx, Mutation{ID: "active-write", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: postRecord("visible")}}}); err != nil {
		t.Fatal(err)
	}
	if len(actor.intents) != 2 || grant.publications != 2 || initial.Head == actor.snapshot.Head {
		t.Fatalf("phase/write history inconsistent: intents=%d publication-checks=%d", len(actor.intents), grant.publications)
	}
}

type pauseRecordStage struct {
	Blocks
	staged chan struct{}
	resume chan struct{}
}

func (b pauseRecordStage) Has(ctx context.Context, id cid.Cid) (bool, error) {
	if haver, ok := b.Blocks.(BlockHaver); ok {
		return haver.Has(ctx, id)
	}
	return false, nil
}

func (b pauseRecordStage) Delete(ctx context.Context, id cid.Cid) error {
	if deleter, ok := b.Blocks.(BlockDeleter); ok {
		return deleter.Delete(ctx, id)
	}
	return nil
}

func (b pauseRecordStage) Put(ctx context.Context, id cid.Cid, data []byte) error {
	if bytes.Contains(data, []byte("race-control")) {
		select {
		case b.staged <- struct{}{}:
		case <-ctx.Done():
			return ctx.Err()
		}
		select {
		case <-b.resume:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return b.Blocks.Put(ctx, id, data)
}

func TestConcurrentDeactivationWinsAgainstPreviouslyAuthorizedWrite(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	r, blocks, actor, signer := newSignedFixture(t)
	initial, err := r.Initialize(ctx, "3jqfcqzm3fo2j")
	if err != nil {
		t.Fatal(err)
	}
	grant := &lifecycleGrant{owner: true, published: true}
	service, err := NewLifecycleService(r, grant)
	if err != nil {
		t.Fatal(err)
	}
	barrier := pauseRecordStage{Blocks: blocks, staged: make(chan struct{}), resume: make(chan struct{})}
	r, err = NewRepository("did:example:alice", barrier, actor, signer)
	if err != nil {
		t.Fatal(err)
	}
	finished := make(chan error, 1)
	go func() {
		_, e := r.Apply(ctx, Mutation{ID: "racing-write", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: postRecord("race-control")}}})
		finished <- e
	}()
	select {
	case <-barrier.staged:
	case err := <-finished:
		t.Fatalf("write never reached staging barrier: %v", err)
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	owner := Principal{Subject: "did:example:alice", Proof: "live-owner"}
	if err = service.Deactivate(ctx, owner); err != nil {
		t.Fatal(err)
	}
	close(barrier.resume)
	if err = <-finished; !errors.Is(err, ErrDenied) {
		t.Fatalf("in-flight write accepted after deactivation: %v", err)
	}
	current, err := actor.Current(ctx)
	if err != nil || current.Head != initial.Head || len(actor.intents) != 1 {
		t.Fatalf("inactive actor advanced head: %+v %v", current, err)
	}
}
