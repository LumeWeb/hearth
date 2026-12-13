package core

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
)

func TestBlobCollectRemovesOnlyUnreferencedUploads(t *testing.T) {
	ctx := context.Background()
	repo, service, _, objects, registry, _ := newBlobServiceFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	owner := Principal{Subject: "did:example:alice", Proof: "live-owner"}
	kept, err := service.Upload(ctx, owner, "image/png", bytes.NewReader([]byte("\x89PNG\r\n\x1a\nkept")))
	if err != nil {
		t.Fatal(err)
	}
	unused, err := service.Upload(ctx, owner, "image/png", bytes.NewReader([]byte("\x89PNG\r\n\x1a\nunused")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = repo.Apply(ctx, Mutation{ID: "keep-blob", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: blobRecord(kept)}}}); err != nil {
		t.Fatal(err)
	}
	if err = service.SetGCGrace(0); err != nil {
		t.Fatal(err)
	}
	removed, err := service.Collect(ctx, owner)
	if err != nil || removed != 1 {
		t.Fatalf("collect removed=%d err=%v", removed, err)
	}
	if _, err = objects.Get(ctx, "did:example:alice", unused.CID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unreferenced bytes retained: %v", err)
	}
	if _, err = registry.Lookup(ctx, "did:example:alice", unused.CID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unreferenced registration retained: %v", err)
	}
	if _, err = service.Get(ctx, kept.CID); err != nil {
		t.Fatalf("referenced blob removed: %v", err)
	}
	if _, err = service.Collect(ctx, Principal{}); !errors.Is(err, ErrDenied) {
		t.Fatalf("anonymous GC: %v", err)
	}
}

func TestBlobQuotaBoundsUploads(t *testing.T) {
	ctx := context.Background()
	repo, service, _, _, _, _ := newBlobServiceFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	owner := Principal{Subject: "did:example:alice", Proof: "live-owner"}
	if err := service.SetQuota(BlobQuota{MaxBlobs: 1, MaxBytes: 1 << 20}); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Upload(ctx, owner, "image/png", bytes.NewReader([]byte("\x89PNG\r\n\x1a\na"))); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Upload(ctx, owner, "image/png", bytes.NewReader([]byte("\x89PNG\r\n\x1a\nb"))); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("quota not enforced: %v", err)
	}
	if _, err := service.Upload(ctx, owner, "image/png", bytes.NewReader([]byte("\x89PNG\r\n\x1a\na"))); err != nil {
		t.Fatalf("idempotent duplicate counted against quota: %v", err)
	}
	if err := service.SetQuota(BlobQuota{MaxBlobs: -1}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("negative quota accepted: %v", err)
	}
}

func TestBlobGetUsesPerHeadAssociationIndex(t *testing.T) {
	ctx := context.Background()
	repo, service, _, _, _, _ := newBlobServiceFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	if err := service.SetGCGrace(0); err != nil {
		t.Fatal(err)
	}
	owner := Principal{Subject: "did:example:alice", Proof: "live-owner"}
	ref, err := service.Upload(ctx, owner, "image/png", bytes.NewReader([]byte("\x89PNG\r\n\x1a\nindexed")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = repo.Apply(ctx, Mutation{ID: "indexed", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: blobRecord(ref)}}}); err != nil {
		t.Fatal(err)
	}
	counted := &countingBlocks{Blocks: repo.blocks}
	read, err := NewRepository("did:example:alice", counted, mustActor(t, repo), repo.signer)
	if err != nil {
		t.Fatal(err)
	}
	read.blobObjects, read.blobRegistry = repo.blobObjects, repo.blobRegistry
	readService, err := NewBlobs("did:example:alice", read, repoBlobPolicy(repo))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = readService.Get(ctx, ref.CID); err != nil {
		t.Fatal(err)
	}
	counted.gets.Store(0)
	if _, err = readService.Get(ctx, ref.CID); err != nil {
		t.Fatal(err)
	}
	if got := counted.gets.Load(); got > 2 {
		t.Fatalf("warm getBlob read %d blocks; expected only the commit and no record scan", got)
	}
}

func mustActor(t *testing.T, repo *Repository) Authority {
	t.Helper()
	return repo.authority
}

func repoBlobPolicy(repo *Repository) BlobPolicy {
	return allowBlobPolicy{}
}

type allowBlobPolicy struct{}

func (allowBlobPolicy) AuthorizeBlobUpload(context.Context, Principal, syntax.DID, string) error {
	return nil
}
func (allowBlobPolicy) AuthorizeBlobRead(context.Context, syntax.DID) error { return nil }

type lookupRecordingRegistry struct {
	*registeredMetadata
	calls int
}

func (l *lookupRecordingRegistry) LookupBlobAssociation(context.Context, syntax.DID, cid.Cid) (BlobRef, string, bool, error) {
	l.calls++
	return BlobRef{}, "", false, nil
}

func TestBlobAssociationUsesEmbeddingLookupInterface(t *testing.T) {
	ctx := context.Background()
	_, service, _, _, registry, _ := newBlobServiceFixture(t)
	index := &lookupRecordingRegistry{registeredMetadata: registry}
	service.registry = index
	id, err := cid.NewPrefixV1(cid.Raw, multihash.SHA2_256).Sum([]byte("interface"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.Get(ctx, id); !errors.Is(err, ErrBlobUnavailable) || index.calls != 1 {
		t.Fatalf("embedding lookup not authoritative: %v calls=%d", err, index.calls)
	}
}

type blockingBlobObjects struct {
	*registeredBytes
	started chan struct{}
	release chan struct{}
}

func (b *blockingBlobObjects) Delete(ctx context.Context, actor syntax.DID, id cid.Cid) error {
	select {
	case <-b.started:
	default:
		close(b.started)
	}
	<-b.release
	return b.registeredBytes.Delete(ctx, actor, id)
}

func TestBlobCollectSerializesWithWrites(t *testing.T) {
	ctx := context.Background()
	repo, service, actor, objects, _, _ := newBlobServiceFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	owner := Principal{Subject: "did:example:alice", Proof: "live-owner"}
	ref, err := service.Upload(ctx, owner, "image/png", bytes.NewReader([]byte("\x89PNG\r\n\x1a\nrace")))
	if err != nil {
		t.Fatal(err)
	}
	if err = service.SetGCGrace(0); err != nil {
		t.Fatal(err)
	}
	blocking := &blockingBlobObjects{registeredBytes: objects, started: make(chan struct{}), release: make(chan struct{})}
	service.objects, repo.blobObjects = blocking, blocking
	collectDone := make(chan error, 1)
	go func() { _, err := service.Collect(ctx, owner); collectDone <- err }()
	<-blocking.started
	writeDone := make(chan error, 1)
	go func() {
		_, err := repo.Apply(ctx, Mutation{ID: "race-write", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: blobRecord(ref)}}})
		writeDone <- err
	}()
	close(blocking.release)
	if err := <-collectDone; err != nil {
		t.Fatalf("collect: %v", err)
	}
	if err := <-writeDone; !errors.Is(err, ErrBlobUnavailable) {
		t.Fatalf("write after collection did not reject removed bytes: %v", err)
	}
	actor.mu.Lock()
	records := len(actor.snapshot.Records)
	actor.mu.Unlock()
	if records != 0 {
		t.Fatalf("write published a dangling blob reference: %d records", records)
	}
}

func TestBlobAssociationRejectsUnsignedExtraRecord(t *testing.T) {
	ctx := context.Background()
	repo, service, actor, _, _, _ := newBlobServiceFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	if err := service.SetGCGrace(0); err != nil {
		t.Fatal(err)
	}
	owner := Principal{Subject: "did:example:alice", Proof: "live-owner"}
	ref, err := service.Upload(ctx, owner, "image/png", bytes.NewReader([]byte("\x89PNG\r\n\x1a\norphan")))
	if err != nil {
		t.Fatal(err)
	}
	path := "app.bsky.feed.post/3jqfcqzm3fo2k"
	if _, err = repo.Apply(ctx, Mutation{ID: "orphan-record", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: path, Record: blobRecord(ref)}}}); err != nil {
		t.Fatal(err)
	}
	view, err := repo.GetRecord(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = repo.Apply(ctx, Mutation{ID: "orphan-delete", Rev: "3jqfcqzm3fo2l", Writes: []Write{{Action: DeleteRecord, Path: path}}}); err != nil {
		t.Fatal(err)
	}
	actor.mu.Lock()
	actor.snapshot.Records[path] = view.CID
	actor.mu.Unlock()
	if _, err = service.Get(ctx, ref.CID); !errors.Is(err, ErrInvalid) && !errors.Is(err, ErrConflict) && !errors.Is(err, ErrBlobUnavailable) {
		t.Fatalf("unsigned record index was trusted: %v", err)
	}
}

func TestBlobUploadOversizeIsTooLarge(t *testing.T) {
	ctx := context.Background()
	repo, service, _, _, _, _ := newBlobServiceFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	owner := Principal{Subject: "did:example:alice", Proof: "live-owner"}
	payload := bytes.Repeat([]byte{0x89}, MaxBlobUploadBytes+1)
	if _, err := service.Upload(ctx, owner, "image/png", bytes.NewReader(payload)); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversize upload error: %v", err)
	}
}

type noUsageRegistry struct{ BlobRegistry }

func TestBlobQuotaFallsBackWhenUsageUnavailable(t *testing.T) {
	ctx := context.Background()
	repo, service, _, _, registry, _ := newBlobServiceFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	service.registry = noUsageRegistry{BlobRegistry: registry}
	if err := service.SetQuota(BlobQuota{MaxBlobs: 1}); err != nil {
		t.Fatal(err)
	}
	owner := Principal{Subject: "did:example:alice", Proof: "live-owner"}
	if _, err := service.Upload(ctx, owner, "image/png", bytes.NewReader([]byte("\x89PNG\r\n\x1a\na"))); err != nil {
		t.Fatal(err)
	}
	if _, err := service.Upload(ctx, owner, "image/png", bytes.NewReader([]byte("\x89PNG\r\n\x1a\nb"))); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("fallback quota not enforced: %v", err)
	}
}

func TestBlobGetAfterWritesDoesNotScanRecords(t *testing.T) {
	ctx := context.Background()
	repo, service, _, _, _, _ := newBlobServiceFixture(t)
	counted := &countingBlocks{Blocks: repo.blocks}
	repo.blocks = counted
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	var err error
	owner := Principal{Subject: "did:example:alice", Proof: "live-owner"}
	ref, err := service.Upload(ctx, owner, "image/png", bytes.NewReader([]byte("\x89PNG\r\n\x1a\ncold")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = repo.Apply(ctx, Mutation{ID: "cold-blob", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: blobRecord(ref)}}}); err != nil {
		t.Fatal(err)
	}
	counted.gets.Store(0)
	if _, err = service.Get(ctx, ref.CID); err != nil {
		t.Fatal(err)
	}
	if got := counted.gets.Load(); got > 1 {
		t.Fatalf("cold getBlob after a write read %d blocks; association index was not maintained", got)
	}
	if _, err = repo.Apply(ctx, Mutation{ID: "cold-unrelated", Rev: "3jqfcqzm3fo2l", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2l", Record: postRecord("unrelated")}}}); err != nil {
		t.Fatal(err)
	}
	counted.gets.Store(0)
	if _, err = service.Get(ctx, ref.CID); err != nil {
		t.Fatal(err)
	}
	if got := counted.gets.Load(); got > 1 {
		t.Fatalf("getBlob after unrelated head advance read %d blocks", got)
	}
}

func TestBlobAssociationTracksFinalBatchState(t *testing.T) {
	ctx := context.Background()
	repo, service, _, _, _, _ := newBlobServiceFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	owner := Principal{Subject: "did:example:alice", Proof: "live-owner"}
	ref, err := service.Upload(ctx, owner, "image/png", bytes.NewReader([]byte("\x89PNG\r\n\x1a\nbatch")))
	if err != nil {
		t.Fatal(err)
	}
	path := "app.bsky.feed.post/3jqfcqzm3fo2k"
	if _, err = repo.Apply(ctx, Mutation{ID: "create-delete", Rev: "3jqfcqzm3fo2k", Writes: []Write{
		{Action: CreateRecord, Path: path, Record: blobRecord(ref)},
		{Action: DeleteRecord, Path: path},
	}}); err != nil {
		t.Fatal(err)
	}
	if _, err = service.Get(ctx, ref.CID); !errors.Is(err, ErrBlobUnavailable) {
		t.Fatalf("deleted batch record kept blob association: %v", err)
	}
}

func TestReopenedRepositoryPrimesBlobIndex(t *testing.T) {
	ctx := context.Background()
	repo, service, actor, objects, registry, _ := newBlobServiceFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	owner := Principal{Subject: "did:example:alice", Proof: "live-owner"}
	ref, err := service.Upload(ctx, owner, "image/png", bytes.NewReader([]byte("\x89PNG\r\n\x1a\nprime")))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = repo.Apply(ctx, Mutation{ID: "prime-blob", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: blobRecord(ref)}}}); err != nil {
		t.Fatal(err)
	}
	fillRepo(t, repo, 100)
	counted := &countingBlocks{Blocks: repo.blocks}
	read, err := NewBlobRepository("did:example:alice", counted, actor, repo.signer, schemaFunc(func(context.Context, syntax.NSID, syntax.RecordKey, map[string]any) error { return nil }), objects, registry)
	if err != nil {
		t.Fatal(err)
	}
	readService, err := NewBlobs("did:example:alice", read, allowBlobPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	if err = read.Prime(ctx); err != nil {
		t.Fatal(err)
	}
	counted.gets.Store(0)
	if _, err = readService.Get(ctx, ref.CID); err != nil {
		t.Fatal(err)
	}
	if got := counted.gets.Load(); got > 1 {
		t.Fatalf("reopened cold getBlob read %d blocks; index was not primed", got)
	}
}

func TestBlobCollectSystemRemovesOrphans(t *testing.T) {
	ctx := context.Background()
	repo, service, _, objects, _, _ := newBlobServiceFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	if err := service.SetGCGrace(0); err != nil {
		t.Fatal(err)
	}
	owner := Principal{Subject: "did:example:alice", Proof: "live-owner"}
	ref, err := service.Upload(ctx, owner, "image/png", bytes.NewReader([]byte("\x89PNG\r\n\x1a\norphan")))
	if err != nil {
		t.Fatal(err)
	}
	removed, err := service.CollectSystem(ctx)
	if err != nil || removed != 1 {
		t.Fatalf("system collect removed=%d err=%v", removed, err)
	}
	if _, err = objects.Get(ctx, "did:example:alice", ref.CID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("orphan bytes retained: %v", err)
	}
}

func TestBlobCollectSkipsRecentUploadUntilGraceElapses(t *testing.T) {
	ctx := context.Background()
	repo, service, _, objects, _, _ := newBlobServiceFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	owner := Principal{Subject: "did:example:alice", Proof: "live-owner"}
	ref, err := service.Upload(ctx, owner, "image/png", bytes.NewReader([]byte("\x89PNG\r\n\x1a\nrecent")))
	if err != nil {
		t.Fatal(err)
	}
	if removed, err := service.CollectSystem(ctx); err != nil || removed != 0 {
		t.Fatalf("recent upload collected: removed=%d err=%v", removed, err)
	}
	if _, err = objects.Get(ctx, "did:example:alice", ref.CID); err != nil {
		t.Fatalf("recent upload bytes lost: %v", err)
	}
	if err = service.SetGCGrace(0); err != nil {
		t.Fatal(err)
	}
	if removed, err := service.CollectSystem(ctx); err != nil || removed != 1 {
		t.Fatalf("grace-expired upload not collected: removed=%d err=%v", removed, err)
	}
}

func TestBlobReadsConcurrentWithWrites(t *testing.T) {
	ctx := context.Background()
	repo, service, _, _, _, _ := newBlobServiceFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	owner := Principal{Subject: "did:example:alice", Proof: "live-owner"}
	ref, err := service.Upload(ctx, owner, "image/png", bytes.NewReader([]byte("\x89PNG\r\n\x1a\nrace-read")))
	if err != nil {
		t.Fatal(err)
	}
	head, err := repo.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rev := syntax.NewTIDFromInteger(head.Rev.Integer() + 1000)
	if _, err = repo.Apply(ctx, Mutation{ID: "race-associated", Rev: rev, Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/" + rev.String(), Record: blobRecord(ref)}}}); err != nil {
		t.Fatal(err)
	}
	read, err := repo.GetRecord(ctx, "app.bsky.feed.post/"+rev.String())
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		for i := 0; i < 50; i++ {
			if _, err := service.Get(ctx, ref.CID); err != nil {
				t.Errorf("concurrent get: %v", err)
				return
			}
			if _, err := service.List(ctx, Principal{}, false, 10, ""); err != nil {
				t.Errorf("concurrent list: %v", err)
				return
			}
			if _, err := repo.GetBlocks(ctx, []cid.Cid{read.CID}); err != nil {
				t.Errorf("concurrent getBlocks: %v", err)
				return
			}
		}
	}()
	head, err = repo.Head(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 50; i++ {
		next := syntax.NewTIDFromInteger(head.Rev.Integer() + uint64(i+1))
		if _, err = repo.Apply(ctx, Mutation{ID: "race-write-" + next.String(), Rev: next, Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/" + next.String(), Record: postRecord("race")}}}); err != nil {
			t.Fatal(err)
		}
		head.Rev = next
	}
	<-done
}

type policyWithoutInventory struct {
	BlobPolicy
}

func TestBlobCollectRequiresInventoryAuthorization(t *testing.T) {
	ctx := context.Background()
	repo, service, _, objects, registry, _ := newBlobServiceFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	owner := Principal{Subject: "did:example:alice", Proof: "live-owner"}
	unused, err := service.Upload(ctx, owner, "image/png", bytes.NewReader([]byte("\x89PNG\r\n\x1a\nunused")))
	if err != nil {
		t.Fatal(err)
	}
	if err = service.SetGCGrace(0); err != nil {
		t.Fatal(err)
	}
	service.policy = policyWithoutInventory{BlobPolicy: service.policy}
	if _, err = service.Collect(ctx, owner); !errors.Is(err, ErrDenied) {
		t.Fatalf("collection without inventory authorization: %v", err)
	}
	if _, err = objects.Get(ctx, "did:example:alice", unused.CID); err != nil {
		t.Fatalf("unauthorized collection removed bytes: %v", err)
	}
	if _, err = registry.Lookup(ctx, "did:example:alice", unused.CID); err != nil {
		t.Fatalf("unauthorized collection removed metadata: %v", err)
	}
}
