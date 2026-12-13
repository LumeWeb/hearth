package core

import (
	"context"
	"testing"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
)

func TestCanceledSelectionFallbackInvalidatesInsteadOfPartialIndex(t *testing.T) {
	ctx := context.Background()
	repo, _, _, _ := newSignedFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	current, err := repo.currentSigned(ctx)
	if err != nil {
		t.Fatal(err)
	}
	repo.cacheMu.Lock()
	repo.cacheHead = cid.Undef
	repo.cacheIndex = &selectionIndex{records: map[string]int{}, nodes: map[string]bool{}}
	repo.cacheMu.Unlock()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	repo.updateSelectionIndex(canceled, current, current, nil, nil, nil, nil)
	repo.cacheMu.Lock()
	index := repo.cacheIndex
	repo.cacheMu.Unlock()
	if index != nil {
		t.Fatalf("canceled fallback kept partial selection index: nodes=%d records=%d", len(index.nodes), len(index.records))
	}
}

func TestDeleteMergeKeepsSelectionIndexExact(t *testing.T) {
	ctx := context.Background()
	repo, _, _, _ := newSignedFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	paths := fillRepo(t, repo, 120)
	head, err := repo.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rev := syntax.NewTIDFromInteger(head.Rev.Integer() + 1000)
	if _, err = repo.Apply(ctx, Mutation{ID: "delete-merge", Rev: rev, Writes: []Write{{Action: DeleteRecord, Path: paths[60]}}}); err != nil {
		t.Fatal(err)
	}
	current, err := repo.currentSigned(ctx)
	if err != nil {
		t.Fatal(err)
	}
	image, err := repo.loadTreeImage(ctx, current.Head.Data, current.Records, false)
	if err != nil {
		t.Fatal(err)
	}
	want := make(map[string]bool, len(image.nodeIDs))
	for _, id := range image.nodeIDs {
		want[id.KeyString()] = true
	}
	repo.cacheMu.Lock()
	got := make(map[string]bool, len(repo.cacheIndex.nodes))
	for key := range repo.cacheIndex.nodes {
		got[key] = true
	}
	repo.cacheMu.Unlock()
	for key := range got {
		if !want[key] {
			t.Fatalf("stale selected MST node after delete merge: %s", key)
		}
	}
	for key := range want {
		if !got[key] {
			t.Fatalf("missing selected MST node after delete merge: %s", key)
		}
	}
}

func TestStaleSelectionReadDoesNotRegressCache(t *testing.T) {
	ctx := context.Background()
	repo, _, _, _ := newSignedFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	fillRepo(t, repo, 50)
	old, err := repo.currentSigned(ctx)
	if err != nil {
		t.Fatal(err)
	}
	head, err := repo.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rev := syntax.NewTIDFromInteger(head.Rev.Integer() + 1000)
	if _, err = repo.Apply(ctx, Mutation{ID: "advance-cache", Rev: rev, Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/" + rev.String(), Record: postRecord("new")}}}); err != nil {
		t.Fatal(err)
	}
	current, err := repo.currentSigned(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = repo.currentSelection(ctx, old); err != nil {
		t.Fatal(err)
	}
	repo.cacheMu.Lock()
	headCID, headRev := repo.cacheHead, repo.cacheRev
	repo.cacheMu.Unlock()
	if !headCID.Equals(current.Head.Commit) || headRev != current.Head.Rev.Integer() {
		t.Fatalf("stale selection read regressed cache: head=%s rev=%d want=%s rev=%d", headCID, headRev, current.Head.Commit, current.Head.Rev.Integer())
	}
	if _, err = repo.currentBlobs(ctx, old); err != nil {
		t.Fatal(err)
	}
	repo.blobMu.Lock()
	blobHead, blobRev := repo.blobHead, repo.blobRev
	repo.blobMu.Unlock()
	if !blobHead.Equals(current.Head.Commit) || blobRev != current.Head.Rev.Integer() {
		t.Fatalf("stale blob read regressed cache: head=%s rev=%d want=%s rev=%d", blobHead, blobRev, current.Head.Commit, current.Head.Rev.Integer())
	}
}

func TestSelectionReadCachesStaleSnapshot(t *testing.T) {
	ctx := context.Background()
	_, blocks, actor, signer := newSignedFixture(t)
	counting := &countingBlocks{Blocks: blocks}
	repo, err := NewRepository("did:example:alice", counting, actor, signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	first, err := repo.Apply(ctx, Mutation{ID: "stale-first", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: postRecord("old")}}})
	if err != nil {
		t.Fatal(err)
	}
	old, err := actor.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = repo.Apply(ctx, Mutation{ID: "stale-second", Rev: "3jqfcqzm3fo2l", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2l", Record: postRecord("new")}}}); err != nil {
		t.Fatal(err)
	}
	id := first.Results[0].CID
	if _, err = repo.buildSelectionIndex(ctx, old); err != nil {
		t.Fatal(err)
	}
	oneBuild := counting.gets.Load()
	counting.gets.Store(0)
	for i := 0; i < 3; i++ {
		found, err := repo.selectionHas(ctx, old, id)
		if err != nil || !found {
			t.Fatalf("stale selection lookup %d: found=%v err=%v", i, found, err)
		}
	}
	gets := counting.gets.Load()
	if gets > oneBuild {
		t.Fatalf("stale selection rebuilt its index: gets=%d one build=%d", gets, oneBuild)
	}
}

func TestSelectionIndexCountsSharedRecordCIDs(t *testing.T) {
	ctx := context.Background()
	repo, _, _, _ := newSignedFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	shared := postRecord("shared")
	paths := []string{"app.bsky.feed.post/3jqfcqzm3fo2k", "app.bsky.feed.post/3jqfcqzm3fo2l", "app.bsky.feed.post/3jqfcqzm3fo2m"}
	writes := make([]Write, 0, len(paths))
	for _, path := range paths {
		writes = append(writes, Write{Action: CreateRecord, Path: path, Record: shared})
	}
	created, err := repo.Apply(ctx, Mutation{ID: "shared-create", Rev: "3jqfcqzm3fo2n", Writes: writes})
	if err != nil {
		t.Fatal(err)
	}
	id := created.Results[0].CID
	if _, err = repo.Apply(ctx, Mutation{ID: "shared-delete", Rev: "3jqfcqzm3fo2p", Writes: []Write{{Action: DeleteRecord, Path: paths[0]}}}); err != nil {
		t.Fatal(err)
	}
	if _, err = repo.Apply(ctx, Mutation{ID: "shared-update", Rev: "3jqfcqzm3fo2q", Writes: []Write{{Action: UpdateRecord, Path: paths[1], Record: postRecord("changed")}}}); err != nil {
		t.Fatal(err)
	}
	if _, err = repo.GetBlocks(ctx, []cid.Cid{id}); err != nil {
		t.Fatalf("shared record block lost after partial removal: %v", err)
	}
}

func TestSelectionReadOnSecondHandleAdvancesCache(t *testing.T) {
	ctx := context.Background()
	writer, blocks, actor, signer := newSignedFixture(t)
	if _, err := writer.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	fillRepo(t, writer, 80)
	head, err := writer.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reader, err := NewRepository("did:example:alice", blocks, actor, signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = reader.GetBlocks(ctx, []cid.Cid{head.Data}); err != nil {
		t.Fatal(err)
	}
	reader.cacheMu.Lock()
	gotHead, gotRev := reader.cacheHead, reader.cacheRev
	reader.cacheMu.Unlock()
	if !gotHead.Equals(head.Commit) || gotRev != head.Rev.Integer() {
		t.Fatalf("second handle kept stale cache: head=%s rev=%d want=%s rev=%d", gotHead, gotRev, head.Commit, head.Rev.Integer())
	}
}
