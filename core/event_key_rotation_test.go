package core

import (
	"bytes"
	"context"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
)

func TestRetainedAcceptedEventDoesNotDependOnCurrentSigningKey(t *testing.T) {
	ctx := context.Background()
	original, blocks, actor, _ := newSignedFixture(t)
	if _, err := original.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	queued, found, err := actor.Next(ctx)
	if err != nil || !found {
		t.Fatalf("accepted event missing: %v", err)
	}
	oldEncoder, err := NewEventEncoder(original)
	if err != nil {
		t.Fatal(err)
	}
	newKey, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	rotated, err := NewRepository("did:example:alice", blocks, actor, testSigner{key: newKey})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = rotated.Export(ctx); err == nil {
		t.Fatal("new signing key incorrectly verified historical signed head")
	}
	newEncoder, err := NewEventEncoder(rotated)
	if err != nil {
		t.Fatal(err)
	}
	stamp := time.Date(2026, 5, 6, 7, 8, 9, 0, time.UTC)
	before, err := oldEncoder.Encode(ctx, queued, stamp)
	if err != nil {
		t.Fatal(err)
	}
	after, err := newEncoder.Encode(ctx, queued, stamp)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("retained accepted event changed after key rotation: %v", err)
	}
}
