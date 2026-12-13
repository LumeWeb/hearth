package core

import (
	"context"
	"errors"
	"testing"

	"github.com/bluesky-social/indigo/atproto/syntax"
)

type liveGrant struct {
	allow        bool
	allowRead    bool
	denyScope    bool
	calls, scope int
	readCalls    int
}

func (g *liveGrant) AuthorizeWrite(_ context.Context, _ Principal, _ syntax.DID) error {
	g.calls++
	if !g.allow {
		return ErrDenied
	}
	return nil
}
func (g *liveGrant) AuthorizeRead(context.Context, Principal, syntax.DID) error {
	g.readCalls++
	if !g.allowRead {
		return ErrDenied
	}
	return nil
}
func (g *liveGrant) AuthorizeMutation(_ context.Context, _ Principal, _ syntax.DID, writes []Write) error {
	g.scope++
	if g.denyScope || len(writes) != 1 {
		return ErrDenied
	}
	return nil
}

func TestRecordServiceRenewsGrantAndScopeBeforeAcceptingOrReplaying(t *testing.T) {
	ctx := context.Background()
	r, _, actor, signer := newSignedFixture(t)
	grant := &liveGrant{}
	if _, err := NewRecordService(r, grant); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unvalidated repository exposed to clients: %v", err)
	}
	validated, err := NewValidatedRepository("did:example:alice", r.blocks, actor, signer, schemaFunc(func(context.Context, syntax.NSID, syntax.RecordKey, map[string]any) error { return nil }))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = validated.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	s, err := NewRecordService(validated, grant)
	if err != nil {
		t.Fatal(err)
	}
	input := Mutation{ID: "live-one", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: postRecord("first")}}}
	owner := Principal{Subject: "did:example:alice", Proof: "host-live-grant"}
	if _, err = s.Apply(ctx, Principal{Subject: "did:example:bob", Proof: "foreign"}, input); !errors.Is(err, ErrDenied) || grant.calls != 0 {
		t.Fatalf("foreign owner reached policy: %v calls=%d", err, grant.calls)
	}
	if _, err = s.Apply(ctx, owner, input); !errors.Is(err, ErrDenied) || grant.calls != 1 {
		t.Fatalf("revoked owner accepted: %v calls=%d", err, grant.calls)
	}
	grant.allow = true
	grant.denyScope = true
	if _, err = s.Apply(ctx, owner, input); !errors.Is(err, ErrDenied) || len(actor.intents) != 1 || grant.scope != 1 {
		t.Fatalf("scoped owner accepted: %v calls=%d", err, grant.scope)
	}
	grant.denyScope = false
	if _, err = s.Apply(ctx, owner, input); err != nil {
		t.Fatal(err)
	}
	grant.allow = false
	if _, err = s.Apply(ctx, owner, input); !errors.Is(err, ErrDenied) || len(actor.intents) != 2 || grant.calls != 4 {
		t.Fatalf("retry bypassed revoked grant: %v calls=%d", err, grant.calls)
	}
	grant.allow = true
	grant.denyScope = true
	if _, err = s.Apply(ctx, owner, input); !errors.Is(err, ErrDenied) || len(actor.intents) != 2 || grant.scope != 3 {
		t.Fatalf("retry bypassed renewed scope: %v calls=%d", err, grant.scope)
	}
}
