package core

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync/atomic"
	"testing"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	car "github.com/ipld/go-car"
)

type countingBlocks struct {
	Blocks
	gets atomic.Int64
}

func (b *countingBlocks) Get(ctx context.Context, id cid.Cid) ([]byte, error) {
	b.gets.Add(1)
	return b.Blocks.Get(ctx, id)
}

func fillRepo(t *testing.T, repo *Repository, count int) []string {
	t.Helper()
	ctx := context.Background()
	head, err := repo.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	nextRev := head.Rev.Integer()
	paths := make([]string, 0, count)
	for base := 0; base < count; base += 200 {
		end := min(base+200, count)
		writes := make([]Write, 0, end-base)
		for i := base; i < end; i++ {
			key := syntax.NewTIDFromInteger(uint64(1_000_000 + i))
			path := "app.bsky.feed.post/" + key.String()
			paths = append(paths, path)
			writes = append(writes, Write{Action: CreateRecord, Path: path, Record: postRecord("scaling")})
		}
		nextRev += 1000
		rev := syntax.NewTIDFromInteger(nextRev)
		if _, err := repo.Apply(ctx, Mutation{ID: "fill-" + rev.String(), Rev: rev, Writes: writes}); err != nil {
			t.Fatalf("fill at %d: %v", base, err)
		}
	}
	return paths
}

func TestReadsTouchOnlyTheirPath(t *testing.T) {
	ctx := context.Background()
	repo, blocks, actor, signer := newSignedFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	paths := fillRepo(t, repo, 1000)
	counted := &countingBlocks{Blocks: blocks}
	read, err := NewRepository("did:example:alice", counted, actor, signer)
	if err != nil {
		t.Fatal(err)
	}
	if err = read.Prime(ctx); err != nil {
		t.Fatal(err)
	}
	counted.gets.Store(0)
	head, err := read.GetHead(ctx)
	if err != nil || !head.Commit.Defined() {
		t.Fatalf("head: %+v %v", head, err)
	}
	if got := counted.gets.Load(); got > 2 {
		t.Fatalf("getHead read %d blocks; expected the signed commit only", got)
	}
	counted.gets.Store(0)
	if _, err = read.GetRecord(ctx, paths[len(paths)/2]); err != nil {
		t.Fatal(err)
	}
	if got := counted.gets.Load(); got > 32 {
		t.Fatalf("getRecord read %d blocks at 1000 records; expected a logged path, not the tree", got)
	}
	counted.gets.Store(0)
	if _, err = read.GetRecord(ctx, "app.bsky.feed.post/3jqfcqzm3zzz"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("absent read: %v", err)
	}
	if got := counted.gets.Load(); got > 32 {
		t.Fatalf("absent getRecord read %d blocks at 1000 records", got)
	}
}

func TestGetBlocksSelectionCachesOneTreeWalk(t *testing.T) {
	ctx := context.Background()
	repo, blocks, actor, signer := newSignedFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	paths := fillRepo(t, repo, 600)
	counted := &countingBlocks{Blocks: blocks}
	read, err := NewRepository("did:example:alice", counted, actor, signer)
	if err != nil {
		t.Fatal(err)
	}
	if err = read.Prime(ctx); err != nil {
		t.Fatal(err)
	}
	current, err := read.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	view, err := read.GetRecord(ctx, paths[0])
	if err != nil {
		t.Fatal(err)
	}
	counted.gets.Store(0)
	first, err := read.GetBlocks(ctx, []cid.Cid{current.Commit, view.CID})
	if err != nil {
		t.Fatalf("first getBlocks: %v", err)
	}
	firstReads := counted.gets.Load()
	if firstReads != 2 {
		t.Fatalf("primed getBlocks read %d blocks; expected only the requested blocks", firstReads)
	}
	counted.gets.Store(0)
	second, err := read.GetBlocks(ctx, []cid.Cid{current.Commit, view.CID})
	if err != nil || !bytes.Equal(first, second) {
		t.Fatalf("second getBlocks: %v", err)
	}
	if got := counted.gets.Load(); got != 2 {
		t.Fatalf("cached getBlocks read %d blocks; expected only the two requested blocks", got)
	}
}

func TestEventCARIsPathMinimalAtScale(t *testing.T) {
	ctx := context.Background()
	repo, _, actor, _ := newSignedFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	paths := fillRepo(t, repo, 1500)
	head, err := repo.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rev := syntax.NewTIDFromInteger(head.Rev.Integer() + 1)
	out, err := repo.Apply(ctx, Mutation{ID: "event-scale", Rev: rev, Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3zzz", Record: postRecord("event")}}})
	if err != nil {
		t.Fatal(err)
	}
	intent := actor.intents[len(actor.intents)-1]
	if intent.Sync {
		t.Fatal("small change fell back to sync")
	}
	if len(intent.CAR) > 32<<10 {
		t.Fatalf("event CAR %d bytes at %d records; expected path-sized payload", len(intent.CAR), len(paths))
	}
	reader, err := car.NewCarReader(bytes.NewReader(intent.CAR))
	if err != nil {
		t.Fatal(err)
	}
	blocks := 0
	root := false
	for {
		block, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		blocks++
		if block.Cid().Equals(out.Snapshot.Head.Data) {
			root = true
		}
	}
	if blocks > 24 || !root {
		t.Fatalf("event CAR blocks=%d root=%v at %d records", blocks, root, len(paths))
	}
}

func TestGetBlocksAfterWritesUsesMaintainedSelection(t *testing.T) {
	ctx := context.Background()
	repo, _, _, _ := newSignedFixture(t)
	counted := &countingBlocks{Blocks: repo.blocks}
	repo.blocks = counted
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	paths := fillRepo(t, repo, 600)
	head, err := repo.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	view, err := repo.GetRecord(ctx, paths[0])
	if err != nil {
		t.Fatal(err)
	}
	counted.gets.Store(0)
	if _, err = repo.GetBlocks(ctx, []cid.Cid{head.Commit, view.CID}); err != nil {
		t.Fatalf("getBlocks after writes: %v", err)
	}
	if got := counted.gets.Load(); got != 2 {
		t.Fatalf("getBlocks after writes read %d blocks; expected only the requested blocks", got)
	}
}

func TestSingleWriteStagesOnlyChangedMSTNodes(t *testing.T) {
	ctx := context.Background()
	repo, blocks, _, _ := newSignedFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	fillRepo(t, repo, 500)
	head, err := repo.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	blocks.mu.Lock()
	before := blocks.puts
	blocks.mu.Unlock()
	rev := syntax.NewTIDFromInteger(head.Rev.Integer() + 1000)
	if _, err = repo.Apply(ctx, Mutation{ID: "diff-write", Rev: rev, Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/" + rev.String(), Record: postRecord("diff")}}}); err != nil {
		t.Fatal(err)
	}
	blocks.mu.Lock()
	after := blocks.puts
	blocks.mu.Unlock()
	if delta := after - before; delta > 32 {
		t.Fatalf("single write staged %d blocks at 500 records; expected path-sized diff", delta)
	}
}

func TestNoOpUpdateKeepsSelectedNodes(t *testing.T) {
	ctx := context.Background()
	repo, _, _, _ := newSignedFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	head, err := repo.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rev := syntax.NewTIDFromInteger(head.Rev.Integer() + 1000)
	path := "app.bsky.feed.post/" + rev.String()
	if _, err = repo.Apply(ctx, Mutation{ID: "noop-create", Rev: rev, Writes: []Write{{Action: CreateRecord, Path: path, Record: postRecord("same")}}}); err != nil {
		t.Fatal(err)
	}
	head, err = repo.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rev = syntax.NewTIDFromInteger(head.Rev.Integer() + 1000)
	if _, err = repo.Apply(ctx, Mutation{ID: "noop-update", Rev: rev, Writes: []Write{{Action: UpdateRecord, Path: path, Record: postRecord("same")}}}); err != nil {
		t.Fatal(err)
	}
	view, err := repo.GetRecord(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	head, err = repo.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = repo.GetBlocks(ctx, []cid.Cid{head.Commit, view.CID}); err != nil {
		t.Fatalf("selected nodes lost after no-op update: %v", err)
	}
}

func TestCreateThenDeleteKeepsSelectedNodes(t *testing.T) {
	ctx := context.Background()
	repo, _, _, _ := newSignedFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	head, err := repo.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rev := syntax.NewTIDFromInteger(head.Rev.Integer() + 1000)
	path := "app.bsky.feed.post/" + rev.String()
	if _, err = repo.Apply(ctx, Mutation{ID: "create-delete", Rev: rev, Writes: []Write{
		{Action: CreateRecord, Path: path, Record: postRecord("gone")},
		{Action: DeleteRecord, Path: path},
	}}); err != nil {
		t.Fatal(err)
	}
	nextHead, err := repo.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = repo.GetBlocks(ctx, []cid.Cid{nextHead.Commit}); err != nil {
		t.Fatalf("commit missing after net no-op batch: %v", err)
	}
	if _, err = repo.GetBlocks(ctx, []cid.Cid{nextHead.Data}); err != nil {
		t.Fatalf("root missing after net no-op batch: %v", err)
	}
}

type countingAuthority struct {
	Authority
	current int
}

func (a *countingAuthority) Current(ctx context.Context) (Snapshot, error) {
	a.current++
	return a.Authority.Current(ctx)
}

func TestNewRepositoryDefersAuthorityScanUntilPrime(t *testing.T) {
	ctx := context.Background()
	repo, blocks, actor, signer := newSignedFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	fillRepo(t, repo, 200)
	counted := &countingAuthority{Authority: actor}
	opened, err := NewRepository("did:example:alice", blocks, counted, signer)
	if err != nil {
		t.Fatal(err)
	}
	if counted.current != 0 {
		t.Fatalf("NewRepository read authority %d times", counted.current)
	}
	if err = opened.Prime(ctx); err != nil {
		t.Fatal(err)
	}
	if counted.current != 1 {
		t.Fatalf("Prime read authority %d times", counted.current)
	}
}
