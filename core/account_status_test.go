package core

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/bluesky-social/indigo/atproto/syntax"
)

type countRegistered struct{ registry *registeredMetadata }

func (c countRegistered) ImportedBlobCount(_ context.Context, did syntax.DID) (int64, error) {
	c.registry.mu.Lock()
	defer c.registry.mu.Unlock()
	var total int64
	for key := range c.registry.refs {
		if len(key) > len(did.String()) && key[:len(did.String())+1] == did.String()+":" {
			total++
		}
	}
	return total, nil
}

type identityProbe struct {
	valid  bool
	checks int
}

func (p *identityProbe) ValidHostedIdentity(context.Context, syntax.DID) (bool, error) {
	p.checks++
	return p.valid, nil
}

func TestAccountStatusReportsIndependentObservedAuthoritiesWithoutInventingAtomicity(t *testing.T) {
	ctx := context.Background()
	repo, blobs, actor, _, registry, _ := newBlobServiceFixture(t)
	initial, err := repo.Initialize(ctx, "3jqfcqzm3fo2j")
	if err != nil {
		t.Fatal(err)
	}
	owner := Principal{Subject: "did:example:alice", Proof: "live-owner"}
	blob, err := blobs.Upload(ctx, owner, "application/octet-stream", bytes.NewReader([]byte{0, 0, 1}))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = repo.Apply(ctx, Mutation{ID: "status-record", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: blobRecord(blob)}}}); err != nil {
		t.Fatal(err)
	}
	grant, identity := &lifecycleGrant{owner: true, published: true}, &identityProbe{valid: true}
	service, err := NewAccountStatusService(repo, blobs, countRegistered{registry}, identity, grant)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.Check(ctx, Principal{}); !errors.Is(err, ErrDenied) {
		t.Fatalf("anonymous diagnostic inventory exposed: %v", err)
	}
	status, err := service.Check(ctx, owner)
	if err != nil || !status.Activated || !status.ValidDID || status.IndexedRecords != 1 || status.ExpectedBlobs != 1 || status.ImportedBlobs != 1 || status.RepoBlocks < 3 || status.RepoCommit == initial.Head.Commit.String() || status.PrivateStateValues != 0 || identity.checks != 1 {
		t.Fatalf("wrong independently observed status: %+v %v", status, err)
	}
	registry.mu.Lock()
	delete(registry.refs, "did:example:alice:"+blob.CID.String())
	registry.mu.Unlock()
	if err = actor.Transition(ctx, AccountActive, AccountDeactivated); err != nil {
		t.Fatal(err)
	}
	identity.valid = false
	status, err = service.Check(ctx, owner)
	if err != nil || status.Activated || status.ValidDID || status.ExpectedBlobs != 1 || status.ImportedBlobs != 0 {
		t.Fatalf("owner recovery status after separate changes: %+v %v", status, err)
	}
	grant.owner = false
	if _, err = service.Check(ctx, owner); !errors.Is(err, ErrDenied) {
		t.Fatalf("revoked owner read status: %v", err)
	}
}
