package core

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/bluesky-social/indigo/atproto/syntax"
)

func TestRepositoryRecordLimitIsConfigurable(t *testing.T) {
	ctx := context.Background()
	repo, _, _, _ := newSignedFixture(t)
	if err := repo.SetLimits(Limits{MaxRecords: 2}); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	head, err := repo.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	next := head.Rev.Integer()
	rev := func() syntax.TID { next++; return syntax.NewTIDFromInteger(next) }
	if _, err := repo.Apply(ctx, Mutation{ID: "limit-one", Rev: rev(), Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: postRecord("one")}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.Apply(ctx, Mutation{ID: "limit-two", Rev: rev(), Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2l", Record: postRecord("two")}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.Apply(ctx, Mutation{ID: "limit-three", Rev: rev(), Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2m", Record: postRecord("three")}}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("third record passed configured limit: %v", err)
	}
	if err := repo.SetLimits(Limits{MaxRecords: 0, MaxExportBytes: -1}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("negative limit accepted: %v", err)
	}
}

func TestExportLimitIsConfigurable(t *testing.T) {
	ctx := context.Background()
	repo, _, _, _ := newSignedFixture(t)
	if err := repo.SetLimits(Limits{MaxExportBytes: 64}); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.Export(ctx); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("small export limit not enforced: %v", err)
	}
	if err := repo.SetLimits(Limits{MaxExportBytes: 1 << 20}); err != nil {
		t.Fatal(err)
	}
	if _, err := repo.Export(ctx); err != nil {
		t.Fatalf("raised export limit rejected: %v", err)
	}
}

func TestImportWireLimitIsStreamingAndConfigurable(t *testing.T) {
	ctx := context.Background()
	repo, _, _, _ := newSignedFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	archive, err := repo.Export(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, _, _, err = parseSourceCARStream(ctx, bytes.NewReader(archive), len(archive)-1); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("one-byte-short import limit accepted: %v", err)
	}
	if _, _, _, _, err = parseSourceCARStream(ctx, bytes.NewReader(archive), len(archive)); err != nil {
		t.Fatalf("exact import limit rejected: %v", err)
	}
	if _, _, _, _, err = parseSourceCARStream(ctx, bytes.NewReader(archive), len(archive)+1); err != nil {
		t.Fatalf("raised import limit rejected: %v", err)
	}
}
