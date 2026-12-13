package core

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"testing"

	indigorepo "github.com/bluesky-social/indigo/atproto/repo"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	car "github.com/ipld/go-car"
	carutil "github.com/ipld/go-car/util"
	"github.com/multiformats/go-multibase"
)

func TestCurrentSignedReadProvesInclusionAndAbsence(t *testing.T) {
	ctx := context.Background()
	r, _, _, signer := newSignedFixture(t)
	if _, err := r.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	path := "app.bsky.feed.post/3jqfcqzm3fo2k"
	out, err := r.Apply(ctx, Mutation{ID: "proof-write", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: path, Record: postRecord("selected")}}})
	if err != nil {
		t.Fatal(err)
	}
	head, err := r.GetHead(ctx)
	if err != nil || head != out.Snapshot.Head {
		t.Fatalf("selected head not verified: %+v %v", head, err)
	}
	view, err := r.GetRecord(ctx, path)
	if err != nil || !view.CID.Equals(out.Results[0].CID) || !bytes.Contains(view.JSON, []byte(`"selected"`)) {
		t.Fatalf("current record unreadable: %+v %v", view, err)
	}
	if _, err = r.GetRecord(ctx, "app.bsky.feed.post/3jqfcqzm3fo2l"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("absent record exposed: %v", err)
	}
	for _, key := range []string{"3jqfcqzm3fo2k", "3jqfcqzm3fo2l"} {
		proof, err := r.GetRecordProof(ctx, "app.bsky.feed.post/"+key)
		if err != nil {
			t.Fatal(err)
		}
		commit, selected, err := indigorepo.LoadRepoFromCAR(ctx, bytes.NewReader(proof))
		if err != nil {
			t.Fatal(err)
		}
		public, err := signer.PublicKey(ctx)
		if err != nil || commit.VerifySignature(public) != nil {
			t.Fatalf("proof not signed by caller-supplied signer: %v", err)
		}
		id, err := selected.GetRecordCID(ctx, "app.bsky.feed.post", syntax.RecordKey(key))
		if key == "3jqfcqzm3fo2k" {
			if err != nil || id == nil || !id.Equals(view.CID) {
				t.Fatalf("signed inclusion absent: %v %v", id, err)
			}
		} else if !errors.Is(err, indigorepo.ErrNotFound) || id != nil {
			t.Fatalf("signed absence failed: %v %v", id, err)
		}
	}
}

func TestRecordPagesUseCurrentHeadAndScopedCursor(t *testing.T) {
	ctx := context.Background()
	r, _, _, _ := newSignedFixture(t)
	if _, err := r.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Apply(ctx, Mutation{ID: "page-source", Rev: "3jqfcqzm3fo2m", Writes: []Write{
		{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: postRecord("old k")},
		{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2l", Record: postRecord("old l")},
	}}); err != nil {
		t.Fatal(err)
	}
	q := RecordQuery{Collection: "app.bsky.feed.post", Limit: 1}
	first, err := r.ListRecords(ctx, q)
	if err != nil || len(first.Records) != 1 || first.Records[0].Path != "app.bsky.feed.post/3jqfcqzm3fo2l" || first.Cursor == "" {
		t.Fatalf("wrong descending page: %+v %v", first, err)
	}
	q.Cursor = first.Cursor
	if _, err = r.ListRecords(ctx, RecordQuery{Collection: "app.bsky.feed.like", Cursor: first.Cursor}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("cursor crossed collection: %v", err)
	}
	if _, err = r.ListRecords(ctx, RecordQuery{Collection: q.Collection, Cursor: first.Cursor, Reverse: true}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("cursor crossed direction: %v", err)
	}
	changed, err := r.Apply(ctx, Mutation{ID: "page-change", Rev: "3jqfcqzm3fo2n", Writes: []Write{{Action: UpdateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: postRecord("new k")}}})
	if err != nil {
		t.Fatal(err)
	}
	second, err := r.ListRecords(ctx, q)
	if err != nil || second.Head != changed.Snapshot.Head || len(second.Records) != 1 || !bytes.Contains(second.Records[0].JSON, []byte(`"new k"`)) {
		t.Fatalf("cursor served historical page: %+v %v", second, err)
	}
	collections, err := r.ListCollections(ctx)
	if err != nil || len(collections) != 1 || collections[0] != q.Collection {
		t.Fatalf("current collections: %v %v", collections, err)
	}
}

func TestGetBlocksRejectsCorruptCurrentCommit(t *testing.T) {
	ctx := context.Background()
	repo, blocks, _, _ := newSignedFixture(t)
	current, err := repo.Initialize(ctx, "3jqfcqzm3fo2j")
	if err != nil {
		t.Fatal(err)
	}
	blocks.mu.Lock()
	blocks.data[current.Head.Commit.String()] = []byte("wrong signed content")
	blocks.mu.Unlock()
	if _, err = repo.GetBlocks(ctx, []cid.Cid{current.Head.Commit}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("corrupt commit exposed by getBlocks: %v", err)
	}
}

func TestGetBlocksCannotExposeHistoricalOrUnacceptedContent(t *testing.T) {
	ctx := context.Background()
	r, blocks, _, _ := newSignedFixture(t)
	if _, err := r.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	path := "app.bsky.feed.post/3jqfcqzm3fo2k"
	first, err := r.Apply(ctx, Mutation{ID: "block-first", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: path, Record: postRecord("old")}}})
	if err != nil {
		t.Fatal(err)
	}
	second, err := r.Apply(ctx, Mutation{ID: "block-second", Rev: "3jqfcqzm3fo2l", Writes: []Write{{Action: UpdateRecord, Path: path, Record: postRecord("new")}}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = blocks.Get(ctx, first.Results[0].CID); err != nil {
		t.Fatal("historical bytes were not retained by test fixture")
	}
	if _, err = r.GetBlocks(ctx, []cid.Cid{first.Results[0].CID}); !errors.Is(err, ErrBlockNotFound) {
		t.Fatalf("historical block exposed: %v", err)
	}
	orphan := testAcceptedCID(t, "unaccepted block")
	if err = blocks.Put(ctx, orphan, []byte("unaccepted block")); err != nil {
		t.Fatal(err)
	}
	if _, err = r.GetBlocks(ctx, []cid.Cid{orphan}); !errors.Is(err, ErrBlockNotFound) {
		t.Fatalf("orphan block exposed: %v", err)
	}
	alternate, err := second.Results[0].CID.StringOfBase(multibase.Base58BTC)
	if err != nil {
		t.Fatal(err)
	}
	alias, err := cid.Decode(alternate)
	if err != nil || !alias.Equals(second.Results[0].CID) || alternate == alias.String() {
		t.Fatalf("alternative CID spelling: %s %v", alternate, err)
	}
	archive, err := r.GetBlocks(ctx, []cid.Cid{alias, second.Snapshot.Head.Commit, second.Results[0].CID})
	if err != nil {
		t.Fatal(err)
	}
	reader := bufio.NewReader(bytes.NewReader(archive))
	header, err := car.ReadHeader(reader)
	if err != nil || len(header.Roots) != 0 {
		t.Fatalf("selected blocks did not use rootless CAR: %v", err)
	}
	ordered := []cid.Cid{second.Results[0].CID, second.Snapshot.Head.Commit}
	for _, want := range ordered {
		id, data, err := carutil.ReadNode(reader)
		if err != nil || !id.Equals(want) || checkedCARBlock(id, data) != nil {
			t.Fatalf("requested order or hash not retained: %s %v", want, err)
		}
	}
	if _, _, err = carutil.ReadNode(reader); !errors.Is(err, io.EOF) {
		t.Fatalf("duplicate block leaked: %v", err)
	}
}
