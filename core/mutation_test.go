package core

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atdata"
	indigorepo "github.com/bluesky-social/indigo/atproto/repo"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
)

func postRecord(text string) []byte {
	return []byte(`{"$type":"app.bsky.feed.post","text":"` + text + `"}`)
}

func TestOrderedMutationCreatesOneSignedNetChange(t *testing.T) {
	ctx := context.Background()
	r, _, actor, signer := newSignedFixture(t)
	initial, err := r.Initialize(ctx, "3jqfcqzm3fo2j")
	if err != nil {
		t.Fatal(err)
	}
	a, b := "app.bsky.feed.post/3jqfcqzm3fo2k", "app.bsky.feed.post/3jqfcqzm3fo2l"
	out, err := r.Apply(ctx, Mutation{ID: "ordered-1", Rev: "3jqfcqzm3fo2m", SwapCommit: initial.Head.Commit, Writes: []Write{
		{Action: CreateRecord, Path: a, Record: postRecord("early")},
		{Action: CreateRecord, Path: b, Record: postRecord("gone")},
		{Action: UpdateRecord, Path: a, Record: postRecord("final")},
		{Action: DeleteRecord, Path: b},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if len(out.Results) != 4 || out.Results[0].CID.Equals(out.Results[2].CID) || out.Results[3].CID.Defined() {
		t.Fatalf("per-write results lost order: %+v", out.Results)
	}
	if len(out.Snapshot.Records) != 1 || !out.Snapshot.Records[a].Equals(out.Results[2].CID) || len(actor.intents) != 2 || len(actor.intents[1].Operations) != 1 || actor.intents[1].Operations[0].Path != a || actor.intents[1].Operations[0].Before.Defined() || !actor.intents[1].Operations[0].After.Equals(out.Results[2].CID) {
		t.Fatalf("accepted net change mismatched ordered writes: %+v %+v", out.Snapshot, actor.intents)
	}
	archive, err := r.Export(ctx)
	if err != nil {
		t.Fatal(err)
	}
	commit, decoded, err := indigorepo.LoadRepoFromCAR(ctx, bytes.NewReader(archive))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := signer.PublicKey(ctx)
	if err != nil || commit.VerifySignature(pub) != nil || !commit.Data.Equals(out.Snapshot.Head.Data) {
		t.Fatalf("signed selected repository invalid: %+v %v", commit, err)
	}
	collection, key, err := syntax.ParseRepoPath(a)
	if err != nil {
		t.Fatal(err)
	}
	raw, selectedCID, err := decoded.GetRecordBytes(ctx, collection, key)
	if err != nil || selectedCID == nil || !selectedCID.Equals(out.Results[2].CID) {
		t.Fatalf("selected record absent: %v %v", selectedCID, err)
	}
	data, err := atdata.UnmarshalCBOR(raw)
	if err != nil || data["text"] != "final" {
		t.Fatalf("selected record not final: %v %v", data, err)
	}
}

func TestMutationLostReplyReturnsOriginalSnapshotAfterLaterHead(t *testing.T) {
	ctx := context.Background()
	r, _, actor, _ := newSignedFixture(t)
	if _, err := r.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	first := Mutation{ID: "owned-one", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: postRecord("first")}}}
	actor.lostReply = true
	if _, err := r.Apply(ctx, first); err == nil {
		t.Fatal("lost reply unexpectedly returned success")
	}
	actor.lostReply = false
	if _, err := r.Apply(ctx, Mutation{ID: "owned-two", Rev: "3jqfcqzm3fo2l", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2l", Record: postRecord("second")}}}); err != nil {
		t.Fatal(err)
	}
	original, err := r.Apply(ctx, first)
	if err != nil || original.Snapshot.Head.Rev != first.Rev || len(original.Snapshot.Records) != 1 || len(actor.intents) != 3 {
		t.Fatalf("original receipt not returned: %+v %v intents=%d", original, err, len(actor.intents))
	}
	changed := first
	changed.Writes = []Write{{Action: CreateRecord, Path: first.Writes[0].Path, Record: postRecord("different")}}
	if _, err = r.Apply(ctx, changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("colliding request ID accepted: %v", err)
	}
}

func TestMutationRejectsStaleSwapAndFailedLateWriteWithoutStaging(t *testing.T) {
	ctx := context.Background()
	r, blocks, actor, _ := newSignedFixture(t)
	initial, err := r.Initialize(ctx, "3jqfcqzm3fo2j")
	if err != nil {
		t.Fatal(err)
	}
	badCID := testAcceptedCID(t, "stale expected")
	if _, err = r.Apply(ctx, Mutation{ID: "bad-swap", Rev: "3jqfcqzm3fo2k", SwapCommit: badCID, Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: postRecord("first")}}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale commit guard passed: %v", err)
	}
	blocks.mu.Lock()
	before := len(blocks.data)
	blocks.mu.Unlock()
	if _, err = r.Apply(ctx, Mutation{ID: "bad-late", Rev: "3jqfcqzm3fo2k", Writes: []Write{
		{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: postRecord("first")},
		{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2l", Record: []byte(`{"$type":"app.bsky.feed.like","text":"wrong type"}`)},
	}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid late write passed: %v", err)
	}
	blocks.mu.Lock()
	after := len(blocks.data)
	blocks.mu.Unlock()
	current, err := actor.Current(ctx)
	if err != nil || current.Head != initial.Head || len(actor.intents) != 1 || before != after {
		t.Fatalf("failure staged or accepted bytes: %+v %v before=%d after=%d", current, err, before, after)
	}
	absent := cid.Undef
	if _, err = r.Apply(ctx, Mutation{ID: "bad-record-swap", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: DeleteRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", SwapRecord: &absent}}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("deleting absent record accepted: %v", err)
	}
}

type schemaFunc func(context.Context, syntax.NSID, syntax.RecordKey, map[string]any) error

func (f schemaFunc) ValidateRecord(ctx context.Context, c syntax.NSID, k syntax.RecordKey, obj map[string]any) error {
	return f(ctx, c, k, obj)
}

func TestMutationExplicitSchemaModeAndAmbiguousJSON(t *testing.T) {
	ctx := context.Background()
	_, blocks, actor, signer := newSignedFixture(t)
	checks := 0
	validator := schemaFunc(func(_ context.Context, _ syntax.NSID, _ syntax.RecordKey, obj map[string]any) error {
		checks++
		if obj["text"] == "reject" {
			return ErrInvalid
		}
		return ErrSchemaUnknown
	})
	r, err := NewValidatedRepository("did:example:alice", blocks, actor, signer, validator)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	path := "app.bsky.feed.post/3jqfcqzm3fo2k"
	input := Mutation{ID: "schema-one", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: path, Record: postRecord("reject")}}}
	if _, err = r.Apply(ctx, input); !errors.Is(err, ErrInvalid) || checks != 1 {
		t.Fatalf("known bad schema accepted: %v checks=%d", err, checks)
	}
	input.Writes[0].Record = postRecord("unknown")
	input.Writes[0].Validation = ValidationRequired
	if _, err = r.Apply(ctx, input); !errors.Is(err, ErrSchemaUnknown) || checks != 2 {
		t.Fatalf("unknown required schema accepted: %v checks=%d", err, checks)
	}
	input.Writes[0].Validation = ValidationDefault
	out, err := r.Apply(ctx, input)
	if err != nil || out.Results[0].ValidationStatus != "unknown" {
		t.Fatalf("default unknown schema rejected: %+v %v", out, err)
	}
	unsafe := []string{
		`{"$type":"app.bsky.feed.post","$type":"app.bsky.feed.post"}`,
		`{"$type":"app.bsky.feed.post","value":9007199254740992}`,
		`{"$type":"app.bsky.feed.post","nested":{"k":1,"k":2}}`,
	}
	for i, raw := range unsafe {
		_, err = r.Apply(ctx, Mutation{ID: string(rune('A' + i)), Rev: "3jqfcqzm3fo2l", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2l", Record: []byte(raw)}}})
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("ambiguous JSON accepted: %s %v", raw, err)
		}
	}
}

func TestStaleRevisionIsConflict(t *testing.T) {
	ctx := context.Background()
	r, _, _, _ := newSignedFixture(t)
	if _, err := r.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	path := "app.bsky.feed.post/3jqfcqzm3fo2k"
	if _, err := r.Apply(ctx, Mutation{ID: "first", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: path, Record: postRecord("first")}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.Apply(ctx, Mutation{ID: "stale", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: UpdateRecord, Path: path, Record: postRecord("stale")}}}); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale revision used non-conflict error: %v", err)
	}
}

type fullOnlyActor struct{ Authority }

func TestApplyReturnsFullSnapshotForAuthorityWithoutDeltaContract(t *testing.T) {
	ctx := context.Background()
	_, blocks, actor, signer := newSignedFixture(t)
	repo, err := NewRepository("did:example:alice", blocks, fullOnlyActor{actor}, signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	out, err := repo.Apply(ctx, Mutation{ID: "full-fallback", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: postRecord("full")}}})
	if err != nil {
		t.Fatal(err)
	}
	if out.Snapshot.Delta || len(out.Snapshot.Records) != 1 {
		t.Fatalf("fallback returned delta snapshot: %+v", out.Snapshot)
	}
}

type headOnlyActor struct{ Authority }

func (a headOnlyActor) Current(ctx context.Context) (Snapshot, error) {
	snapshot, err := a.Authority.Current(ctx)
	snapshot.Records = nil
	return snapshot, err
}

func TestApplyRebuildsFullFallbackWithoutRecordMap(t *testing.T) {
	ctx := context.Background()
	_, blocks, actor, signer := newSignedFixture(t)
	repo, err := NewRepository("did:example:alice", blocks, headOnlyActor{actor}, signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	out, err := repo.Apply(ctx, Mutation{ID: "head-only-fallback", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: postRecord("full")}}})
	if err != nil {
		t.Fatal(err)
	}
	if out.Snapshot.Delta || len(out.Snapshot.Records) != 1 {
		t.Fatalf("head-only fallback returned incomplete snapshot: %+v", out.Snapshot)
	}
}

type transientLookupActor struct {
	Authority
	armed        bool
	lookupFailed bool
}

func (a *transientLookupActor) Accept(ctx context.Context, expected cid.Cid, next Snapshot, intent Intent, token RequestToken) error {
	if err := a.Authority.Accept(ctx, expected, next, intent, token); err != nil {
		return err
	}
	if a.armed {
		a.lookupFailed = true
		return errors.New("accept reply lost")
	}
	return nil
}

func (a *transientLookupActor) Accepted(ctx context.Context, id string) (Receipt, error) {
	if a.lookupFailed {
		return Receipt{}, errors.New("recovery lookup unavailable")
	}
	return a.Authority.Accepted(ctx, id)
}

func TestAmbiguousAcceptanceLookupRetainsStagedBlocks(t *testing.T) {
	ctx := context.Background()
	_, blocks, actor, signer := newSignedFixture(t)
	authority := &transientLookupActor{Authority: actor}
	repo, err := NewRepository("did:example:alice", blocks, authority, signer)
	if err != nil {
		t.Fatal(err)
	}
	initial, err := repo.Initialize(ctx, "3jqfcqzm3fo2j")
	if err != nil {
		t.Fatal(err)
	}
	authority.armed = true
	blocks.mu.Lock()
	before := len(blocks.data)
	blocks.mu.Unlock()
	if _, err = repo.Apply(ctx, Mutation{ID: "ambiguous-lookup", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: postRecord("retained")}}}); err == nil {
		t.Fatal("ambiguous acceptance returned success")
	}
	blocks.mu.Lock()
	after := len(blocks.data)
	blocks.mu.Unlock()
	if after <= before {
		t.Fatalf("ambiguous acceptance discarded staged blocks: before=%d after=%d err=%v", before, after, err)
	}
	current, err := actor.Current(ctx)
	if err != nil || current.Head == initial.Head {
		t.Fatalf("accepted mutation did not advance actor: head=%s err=%v", current.Head, err)
	}
}
