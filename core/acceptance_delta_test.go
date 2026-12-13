package core

import (
	"errors"
	"testing"

	"github.com/ipfs/go-cid"
)

func TestAcceptanceDeltaBaselineRejectsUnreportedRecordChange(t *testing.T) {
	first := testAcceptedCID(t, "delta-first")
	second := testAcceptedCID(t, "delta-second")
	root, nextRoot := testAcceptedCID(t, "delta-root"), testAcceptedCID(t, "delta-next-root")
	recordA, recordB := testAcceptedCID(t, "delta-a"), testAcceptedCID(t, "delta-b")
	before := Snapshot{DID: "did:example:alice", Head: Head{Commit: first, Data: root, Rev: "3jqfcqzm3fo2j"}}
	next := Snapshot{DID: before.DID, Head: Head{Commit: second, Data: nextRoot, Rev: "3jqfcqzm3fo2k"}, Records: map[string]cid.Cid{
		"app.bsky.feed.post/3jqfcqzm3fo2k": recordA,
		"app.bsky.feed.post/3jqfcqzm3fo2l": recordB,
	}}
	intent := Intent{Commit: second, Previous: first, Since: before.Head.Rev, PrevData: root, Operations: []RecordChange{{Path: "app.bsky.feed.post/3jqfcqzm3fo2k", After: recordA}}}
	baseline := DeltaBaseline{Records: map[string]cid.Cid{}, Count: 0}
	if err := ValidateAcceptanceDeltaWithBaseline(&before, first, next, intent, baseline); !errors.Is(err, ErrConflict) {
		t.Fatalf("unreported second record accepted: %v", err)
	}
}

func TestAcceptanceDeltaBaselineRejectsFabricatedBefore(t *testing.T) {
	first := testAcceptedCID(t, "delta-before-first")
	second := testAcceptedCID(t, "delta-before-second")
	root, nextRoot := testAcceptedCID(t, "delta-before-root"), testAcceptedCID(t, "delta-before-next-root")
	claimed := testAcceptedCID(t, "delta-claimed")
	before := Snapshot{DID: "did:example:alice", Head: Head{Commit: first, Data: root, Rev: "3jqfcqzm3fo2j"}}
	next := Snapshot{DID: before.DID, Head: Head{Commit: second, Data: nextRoot, Rev: "3jqfcqzm3fo2k"}, Records: map[string]cid.Cid{}}
	intent := Intent{Commit: second, Previous: first, Since: before.Head.Rev, PrevData: root, Operations: []RecordChange{{Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Before: claimed}}}
	baseline := DeltaBaseline{Records: map[string]cid.Cid{}, Count: 1}
	if err := ValidateAcceptanceDeltaWithBaseline(&before, first, next, intent, baseline); !errors.Is(err, ErrConflict) {
		t.Fatalf("fabricated Before accepted: %v", err)
	}
}

func TestAcceptanceDeltaBaselineAcceptsValidCreate(t *testing.T) {
	first := testAcceptedCID(t, "delta-valid-first")
	second := testAcceptedCID(t, "delta-valid-second")
	root, nextRoot := testAcceptedCID(t, "delta-valid-root"), testAcceptedCID(t, "delta-valid-next-root")
	record := testAcceptedCID(t, "delta-valid-record")
	before := Snapshot{DID: "did:example:alice", Head: Head{Commit: first, Data: root, Rev: "3jqfcqzm3fo2j"}}
	next := Snapshot{DID: before.DID, Head: Head{Commit: second, Data: nextRoot, Rev: "3jqfcqzm3fo2k"}, Records: map[string]cid.Cid{"app.bsky.feed.post/3jqfcqzm3fo2k": record}}
	intent := Intent{Commit: second, Previous: first, Since: before.Head.Rev, PrevData: root, Operations: []RecordChange{{Path: "app.bsky.feed.post/3jqfcqzm3fo2k", After: record}}}
	if err := ValidateAcceptanceDeltaWithBaseline(&before, first, next, intent, DeltaBaseline{Records: map[string]cid.Cid{}, Count: 0}); err != nil {
		t.Fatalf("valid baseline create rejected: %v", err)
	}
}

func TestAcceptanceDeltaWithoutRecordBaselineSkipsBefore(t *testing.T) {
	first := testAcceptedCID(t, "delta-skip-first")
	second := testAcceptedCID(t, "delta-skip-second")
	root, nextRoot := testAcceptedCID(t, "delta-skip-root"), testAcceptedCID(t, "delta-skip-next-root")
	claimed := testAcceptedCID(t, "delta-skip-claimed")
	before := Snapshot{DID: "did:example:alice", Head: Head{Commit: first, Data: root, Rev: "3jqfcqzm3fo2j"}}
	next := Snapshot{DID: before.DID, Head: Head{Commit: second, Data: nextRoot, Rev: "3jqfcqzm3fo2k"}, Records: map[string]cid.Cid{}}
	intent := Intent{Commit: second, Previous: first, Since: before.Head.Rev, PrevData: root, Operations: []RecordChange{{Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Before: claimed}}}
	if err := ValidateAcceptanceDelta(&before, first, next, intent); err != nil {
		t.Fatalf("head-only delta unexpectedly checked Before: %v", err)
	}
}

func TestAcceptanceDeltaRejectsWrongAfter(t *testing.T) {
	first := testAcceptedCID(t, "delta-wrong-first")
	second := testAcceptedCID(t, "delta-wrong-second")
	root, nextRoot := testAcceptedCID(t, "delta-wrong-root"), testAcceptedCID(t, "delta-wrong-next-root")
	actual, claimed := testAcceptedCID(t, "delta-wrong-actual"), testAcceptedCID(t, "delta-wrong-claimed")
	before := Snapshot{DID: "did:example:alice", Head: Head{Commit: first, Data: root, Rev: "3jqfcqzm3fo2j"}}
	next := Snapshot{DID: before.DID, Head: Head{Commit: second, Data: nextRoot, Rev: "3jqfcqzm3fo2k"}, Records: map[string]cid.Cid{"app.bsky.feed.post/3jqfcqzm3fo2k": actual}}
	intent := Intent{Commit: second, Previous: first, Since: before.Head.Rev, PrevData: root, Operations: []RecordChange{{Path: "app.bsky.feed.post/3jqfcqzm3fo2k", After: claimed}}}
	if err := ValidateAcceptanceDeltaWithBaseline(&before, first, next, intent, DeltaBaseline{Records: map[string]cid.Cid{}, Count: 0}); !errors.Is(err, ErrConflict) {
		t.Fatalf("wrong After accepted: %v", err)
	}
}

func TestAcceptanceDeltaDigestRejectsUntouchedRecordSwap(t *testing.T) {
	first := testAcceptedCID(t, "delta-digest-first")
	second := testAcceptedCID(t, "delta-digest-second")
	root, nextRoot := testAcceptedCID(t, "delta-digest-root"), testAcceptedCID(t, "delta-digest-next-root")
	path := "app.bsky.feed.post/3jqfcqzm3fo2j"
	oldCID, newCID := testAcceptedCID(t, "delta-digest-old"), testAcceptedCID(t, "delta-digest-new")
	before := Snapshot{DID: "did:example:alice", Head: Head{Commit: first, Data: root, Rev: "3jqfcqzm3fo2j"}}
	next := Snapshot{DID: before.DID, Head: Head{Commit: second, Data: nextRoot, Rev: "3jqfcqzm3fo2k"}, Records: map[string]cid.Cid{path: newCID}}
	intent := Intent{Commit: second, Previous: first, Since: before.Head.Rev, PrevData: root}
	baseline := DeltaBaseline{Records: map[string]cid.Cid{path: oldCID}, Count: 1, Digest: RecordSetDigest(map[string]cid.Cid{path: oldCID}), HasDigest: true}
	if err := ValidateAcceptanceDeltaWithBaseline(&before, first, next, intent, baseline); !errors.Is(err, ErrConflict) {
		t.Fatalf("untouched record swap accepted: %v", err)
	}
}
