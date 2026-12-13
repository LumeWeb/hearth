package core

import (
	"context"
	"errors"
	"testing"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
)

func TestReadServiceRenewsAnonymousPublicPolicyForEveryRoute(t *testing.T) {
	ctx := context.Background()
	_, blocks, actor, signer := newSignedFixture(t)
	r, err := NewValidatedRepository("did:example:alice", blocks, actor, signer, schemaFunc(func(context.Context, syntax.NSID, syntax.RecordKey, map[string]any) error { return nil }))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	path := "app.bsky.feed.post/3jqfcqzm3fo2k"
	out, err := r.Apply(ctx, Mutation{ID: "public-read", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: path, Record: postRecord("visible")}}})
	if err != nil {
		t.Fatal(err)
	}
	policy := &liveGrant{}
	service, err := NewRecordService(r, policy)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.Get(ctx, Principal{}, path); !errors.Is(err, ErrDenied) || policy.readCalls != 1 {
		t.Fatalf("anonymous read without policy grant: %v calls=%d", err, policy.readCalls)
	}
	policy.allowRead = true
	view, err := service.Get(ctx, Principal{}, path)
	if err != nil || !view.CID.Equals(out.Results[0].CID) {
		t.Fatalf("authorized current record: %+v %v", view, err)
	}
	if _, err = service.List(ctx, Principal{}, RecordQuery{Collection: "app.bsky.feed.post"}); err != nil {
		t.Fatal(err)
	}
	if _, err = service.Proof(ctx, Principal{}, path); err != nil {
		t.Fatal(err)
	}
	if _, err = service.Blocks(ctx, Principal{}, []cid.Cid{out.Snapshot.Head.Commit}); err != nil {
		t.Fatal(err)
	}
	if _, err = service.Head(ctx, Principal{}); err != nil {
		t.Fatal(err)
	}
	policy.allowRead = false
	if _, err = service.Export(ctx, Principal{}); !errors.Is(err, ErrDenied) || policy.readCalls != 7 {
		t.Fatalf("revoked anonymous export succeeded: %v calls=%d", err, policy.readCalls)
	}
}
