package core

import (
	"context"
	"errors"
	"testing"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
)

func testAcceptedCID(t *testing.T, value string) cid.Cid {
	t.Helper()
	id, err := cid.NewPrefixV1(cid.DagCBOR, multihash.SHA2_256).Sum([]byte(value))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestActorAcceptanceBindsSortedIndexChangesToOneHeadAndIntent(t *testing.T) {
	first, second := testAcceptedCID(t, "first signed commit"), testAcceptedCID(t, "next signed commit")
	root, updated := testAcceptedCID(t, "first tree"), testAcceptedCID(t, "next tree")
	record := testAcceptedCID(t, "record bytes")
	before := Snapshot{DID: syntax.DID("did:example:alice"), Head: Head{Commit: first, Data: root, Rev: syntax.TID("3jqfcqzm3fo2j")}, Records: map[string]cid.Cid{}}
	if err := ValidateAcceptance(nil, cid.Undef, before, Intent{Commit: first}); err != nil {
		t.Fatalf("initial accepted actor rejected: %v", err)
	}
	path := "app.bsky.feed.post/3jqfcqzm3fo2k"
	next := Snapshot{DID: before.DID, Head: Head{Commit: second, Data: updated, Rev: syntax.TID("3jqfcqzm3fo2k")}, Records: map[string]cid.Cid{path: record}}
	intent := Intent{Commit: second, Previous: first, Since: before.Head.Rev, PrevData: root, Operations: []RecordChange{{Path: path, After: record}}}
	if err := ValidateAcceptance(&before, first, next, intent); err != nil {
		t.Fatalf("single indexed change rejected: %v", err)
	}
	misreported := intent
	misreported.Operations = nil
	if err := ValidateAcceptance(&before, first, next, misreported); !errors.Is(err, ErrConflict) {
		t.Fatalf("unreported index change accepted: %v", err)
	}
	if err := ValidateAcceptance(&before, second, next, intent); !errors.Is(err, ErrConflict) {
		t.Fatalf("stale expected commit accepted: %v", err)
	}
	misreported = intent
	misreported.Operations = []RecordChange{{Path: path, After: root}}
	if err := ValidateAcceptance(&before, first, next, misreported); !errors.Is(err, ErrConflict) {
		t.Fatalf("wrong record CID accepted: %v", err)
	}
	bad := next
	bad.Records = map[string]cid.Cid{"malformed/path/extra": record}
	misreported.Operations = []RecordChange{{Path: "malformed/path/extra", After: record}}
	if err := ValidateAcceptance(&before, first, bad, misreported); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid indexed path accepted: %v", err)
	}
}

func TestActorAcceptanceRejectsUnprovedGenesisAndUnverifiableEventPayload(t *testing.T) {
	first, root := testAcceptedCID(t, "first commit"), testAcceptedCID(t, "first tree")
	s := Snapshot{DID: "did:example:alice", Head: Head{Commit: first, Data: root, Rev: "3jqfcqzm3fo2j"}}
	if err := ValidateAcceptance(nil, first, s, Intent{Commit: first}); !errors.Is(err, ErrConflict) {
		t.Fatalf("genesis with predecessor accepted: %v", err)
	}
	s.Records = map[string]cid.Cid{"app.bsky.feed.post/3jqfcqzm3fo2j": root}
	if err := ValidateAcceptance(nil, cid.Undef, s, Intent{Commit: first}); !errors.Is(err, ErrConflict) {
		t.Fatalf("genesis with fabricated record accepted: %v", err)
	}
	s.Records = nil
	if err := ValidateAcceptance(nil, cid.Undef, s, Intent{Commit: first, CAR: []byte{0x01}}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("unverifiable event CAR accepted: %v", err)
	}
}

func TestActorTokenRequiresBoundedNonemptyID(t *testing.T) {
	if err := ValidateToken(RequestToken{ID: "owner-1"}); err != nil {
		t.Fatalf("valid token rejected: %v", err)
	}
	for _, id := range []string{"", string(make([]byte, 257))} {
		if err := ValidateToken(RequestToken{ID: id}); !errors.Is(err, ErrInvalid) {
			t.Fatalf("invalid token ID accepted: %v", err)
		}
	}
}

func TestAcceptanceValidationHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ValidateAcceptanceContext(ctx, nil, cid.Undef, Snapshot{}, Intent{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled acceptance: %v", err)
	}
}
