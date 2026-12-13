package core

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
)

func TestGetBlocksOversizeReturnsErrTooLarge(t *testing.T) {
	ctx := context.Background()
	repo, _, _, _ := newSignedFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	writes := make([]Write, 0, 9)
	paths := make([]string, 0, 9)
	for i := 0; i < 9; i++ {
		path := "app.bsky.feed.post/" + syntax.NewTIDFromInteger(uint64(1_000_000+i)).String()
		paths = append(paths, path)
		writes = append(writes, Write{Action: CreateRecord, Path: path, Record: postRecord(strings.Repeat("a", 950_000) + fmt.Sprint(i))})
	}
	if _, err := repo.Apply(ctx, Mutation{ID: "oversize", Rev: "3jqfcqzm3fo2k", Writes: writes}); err != nil {
		t.Fatal(err)
	}
	head, err := repo.GetHead(ctx)
	if err != nil {
		t.Fatal(err)
	}
	ids := []cid.Cid{head.Commit}
	for _, path := range paths {
		view, err := repo.GetRecord(ctx, path)
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, view.CID)
	}
	if _, err = repo.GetBlocks(ctx, ids); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversize getBlocks error = %v, want ErrTooLarge", err)
	}
}
