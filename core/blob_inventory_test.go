package core

import (
	"context"
	"strings"
	"testing"

	"github.com/ipfs/go-cid"
)

func TestResetBlobIndexClearsInventoryRows(t *testing.T) {
	repo := &Repository{blobRows: []blobInventoryRow{{CID: cid.Undef}}}
	repo.resetBlobIndex(cid.Undef, 0)
	if repo.blobRows != nil {
		t.Fatalf("reset retained %d inventory rows", len(repo.blobRows))
	}
}

func TestBlobListAcceptsOpaqueRegistryGeneration(t *testing.T) {
	ctx := context.Background()
	repo, service, _, _, registry, _ := newBlobServiceFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	owner := Principal{Subject: "did:example:alice", Proof: "live-owner"}
	if _, err := service.Upload(ctx, owner, "application/octet-stream", strings.NewReader("payload")); err != nil {
		t.Fatal(err)
	}
	registry.mu.Lock()
	registry.generationText = "replica/01J2QZ3V5K7M9N1P3R5T7W9Y"
	registry.mu.Unlock()
	if _, err := service.List(ctx, Principal{}, false, 10, ""); err != nil {
		t.Fatalf("opaque registry generation rejected: %v", err)
	}
}
