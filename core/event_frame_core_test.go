package core

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	comatproto "github.com/bluesky-social/indigo/api/atproto"
	"github.com/bluesky-social/indigo/atproto/atdata"
)

func TestAcceptedCommitFrameDecodesWithIndigoTypes(t *testing.T) {
	ctx := context.Background()
	r, _, actor, _ := newSignedFixture(t)
	if _, err := r.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	path := "app.bsky.feed.post/3jqfcqzm3fo2k"
	result, err := r.Apply(ctx, Mutation{ID: "frame-one", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: path, Record: postRecord("hello")}}})
	if err != nil {
		t.Fatal(err)
	}
	intent := actor.intents[len(actor.intents)-1]
	frame, err := encodeEventFrame(ctx, QueuedIntent{DID: result.Snapshot.DID, Sequence: 17, Intent: intent}, result.Snapshot, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	header, err := atdata.MarshalCBOR(map[string]any{"op": int64(1), "t": "#commit"})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(frame, header) {
		t.Fatal("missing subscribeRepos #commit envelope")
	}
	var body comatproto.SyncSubscribeRepos_Commit
	if err = body.UnmarshalCBOR(bytes.NewReader(frame[len(header):])); err != nil {
		t.Fatal(err)
	}
	if body.Seq != 17 || body.Repo != "did:example:alice" || body.Rev != result.Snapshot.Head.Rev.String() || len(body.Ops) != 1 || body.Ops[0].Action != "create" || body.Ops[0].Path != path || body.Ops[0].Cid == nil || !bytes.Equal(body.Blocks, intent.CAR) {
		t.Fatalf("indigo decoded wrong commit: %+v", body)
	}
}

func TestOversizedEventChangesSelectSmallSignedSyncHint(t *testing.T) {
	ctx := context.Background()
	r, _, actor, _ := newSignedFixture(t)
	if _, err := r.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	writes := make([]Write, 0, 6)
	for i := range 6 {
		path := "app.bsky.feed.post/3jqfcqzm3fo2" + string(rune('k'+i))
		writes = append(writes, Write{Action: CreateRecord, Path: path, Record: postRecord(strings.Repeat(string(rune('a'+i)), 910_000))})
	}
	out, err := r.Apply(ctx, Mutation{ID: "large-event", Rev: "3jqfcqzm3fo2z", Writes: writes})
	if err != nil {
		t.Fatal(err)
	}
	intent := actor.intents[len(actor.intents)-1]
	ids := selectedEventBlocks(t, intent.CAR)
	if !intent.Sync || len(ids) != 1 || !ids[out.Snapshot.Head.Commit.String()] || len(intent.CAR) >= maxEventFrameBytes {
		t.Fatalf("oversized change was not a bounded signed sync hint: sync=%v ids=%v bytes=%d", intent.Sync, ids, len(intent.CAR))
	}
	frame, err := encodeEventFrame(ctx, QueuedIntent{DID: out.Snapshot.DID, Sequence: 22, Intent: intent}, out.Snapshot, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	header, err := atdata.MarshalCBOR(map[string]any{"op": int64(1), "t": "#sync"})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.HasPrefix(frame, header) {
		t.Fatal("missing subscribeRepos #sync envelope")
	}
	var body comatproto.SyncSubscribeRepos_Sync
	if err = body.UnmarshalCBOR(bytes.NewReader(frame[len(header):])); err != nil || body.Seq != 22 || body.Rev != out.Snapshot.Head.Rev.String() || !bytes.Equal(body.Blocks, intent.CAR) {
		t.Fatalf("indigo decoded wrong sync hint: %+v %v", body, err)
	}
}
