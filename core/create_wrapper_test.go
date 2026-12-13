package core

import (
	"context"
	"testing"
)

func TestTrustedCreateWrapperUsesSameIdempotentAcceptanceAsBatch(t *testing.T) {
	ctx := context.Background()
	r, blocks, actor, signer := newSignedFixture(t)
	if _, err := r.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	first, err := r.Create(ctx, "app.bsky.feed.post", "3jqfcqzm3fo2k", postRecord("wrapper"), "3jqfcqzm3fo2k")
	if err != nil {
		t.Fatal(err)
	}
	reopened, err := NewRepository("did:example:alice", blocks, actor, signer)
	if err != nil {
		t.Fatal(err)
	}
	again, err := reopened.Create(ctx, "app.bsky.feed.post", "3jqfcqzm3fo2k", postRecord("wrapper"), "3jqfcqzm3fo2k")
	if err != nil || again.Head != first.Head || len(actor.intents) != 2 {
		t.Fatalf("trusted wrapper retry lost receipt: %+v %+v %v", first, again, err)
	}
}
