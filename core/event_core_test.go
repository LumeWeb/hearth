package core

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"

	car "github.com/ipld/go-car"
)

func selectedEventBlocks(t *testing.T, raw []byte) map[string]bool {
	t.Helper()
	reader, err := car.NewCarReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]bool{}
	for {
		block, err := reader.Next()
		if errors.Is(err, io.EOF) {
			return out
		}
		if err != nil {
			t.Fatal(err)
		}
		out[block.Cid().String()] = true
	}
}

func TestEventSelectionRejectsCorruptCARThroughVerifiedReader(t *testing.T) {
	ctx := context.Background()
	repo, _, actor, _ := newSignedFixture(t)
	accepted, err := repo.Initialize(ctx, "3jqfcqzm3fo2j")
	if err != nil {
		t.Fatal(err)
	}
	intent := actor.intents[0].Clone()
	if err = verifyEventCAR(ctx, accepted, intent); err != nil {
		t.Fatal(err)
	}
	corrupt := bytes.Clone(intent.CAR)
	corrupt[len(corrupt)-1] ^= 1
	intent.CAR = corrupt
	if err = verifyEventCAR(ctx, accepted, intent); !errors.Is(err, ErrInvalid) {
		t.Fatalf("corrupt event block accepted: %v", err)
	}
}

func TestAcceptedChangeCARContainsSignedHeadAndChangedRecordsNotUnchangedValues(t *testing.T) {
	ctx := context.Background()
	r, _, actor, _ := newSignedFixture(t)
	genesis, err := r.Initialize(ctx, "3jqfcqzm3fo2j")
	if err != nil {
		t.Fatal(err)
	}
	if len(actor.intents[0].CAR) == 0 || !selectedEventBlocks(t, actor.intents[0].CAR)[genesis.Head.Commit.String()] {
		t.Fatal("genesis accepted without signed event CAR")
	}
	first, err := r.Apply(ctx, Mutation{ID: "event-first", Rev: "3jqfcqzm3fo2k", Writes: []Write{
		{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: postRecord("later updated")},
		{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2l", Record: postRecord("keep unchanged")},
	}})
	if err != nil {
		t.Fatal(err)
	}
	keep := first.Results[1].CID
	changed, err := r.Apply(ctx, Mutation{ID: "event-second", Rev: "3jqfcqzm3fo2m", Writes: []Write{{Action: UpdateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: postRecord("new")}}})
	if err != nil {
		t.Fatal(err)
	}
	intent := actor.intents[len(actor.intents)-1]
	ids := selectedEventBlocks(t, intent.CAR)
	if len(intent.CAR) == 0 || intent.Sync || !ids[changed.Snapshot.Head.Commit.String()] || !ids[changed.Snapshot.Head.Data.String()] || !ids[changed.Results[0].CID.String()] || ids[keep.String()] {
		t.Fatalf("wrong event change CAR: present=%v sync=%v", ids, intent.Sync)
	}
	full, err := r.Export(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !selectedEventBlocks(t, full)[keep.String()] {
		t.Fatal("current signed snapshot lost unchanged record")
	}
}

func TestActorAcceptanceRejectsAlteredAcceptedEventCAR(t *testing.T) {
	ctx := context.Background()
	r, _, actor, _ := newSignedFixture(t)
	if _, err := r.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	prior, err := actor.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	out, err := r.Apply(ctx, Mutation{ID: "event-fresh", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: postRecord("signed")}}})
	if err != nil {
		t.Fatal(err)
	}
	intent := actor.intents[len(actor.intents)-1].Clone()
	if err = ValidateAcceptance(&prior, prior.Head.Commit, out.Snapshot, intent); err != nil {
		t.Fatalf("genuine event rejected: %v", err)
	}
	if len(intent.CAR) == 0 {
		t.Fatal("accepted mutation lacked event payload")
	}
	intent.CAR[len(intent.CAR)-1] ^= 0x01
	if err = ValidateAcceptance(&prior, prior.Head.Commit, out.Snapshot, intent); !errors.Is(err, ErrInvalid) {
		t.Fatalf("altered event accepted: %v", err)
	}
}
