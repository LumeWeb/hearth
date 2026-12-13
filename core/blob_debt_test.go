package core

import (
	"bytes"
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
)

type failingRegisterRegistry struct {
	*registeredMetadata
}

func (r *failingRegisterRegistry) Register(context.Context, syntax.DID, BlobRef) error {
	return ErrDenied
}

type denySecondUploadPolicy struct {
	checks int
}

func (p *denySecondUploadPolicy) AuthorizeBlobUpload(context.Context, Principal, syntax.DID, string) error {
	p.checks++
	if p.checks > 1 {
		return ErrDenied
	}
	return nil
}

func (p *denySecondUploadPolicy) AuthorizeBlobRead(context.Context, syntax.DID) error {
	return nil
}

type countingListRegistry struct {
	*registeredMetadata
	lists   int
	lookups int
}

func (r *countingListRegistry) List(ctx context.Context, actor syntax.DID) ([]BlobRef, error) {
	r.lists++
	return r.registeredMetadata.List(ctx, actor)
}

func (r *countingListRegistry) Lookup(ctx context.Context, actor syntax.DID, id cid.Cid) (BlobRef, error) {
	r.lookups++
	return r.registeredMetadata.Lookup(ctx, actor, id)
}

func TestFailedBlobRegistrationDoesNotLeakBytes(t *testing.T) {
	ctx := context.Background()
	repo, service, _, objects, registry, _ := newBlobServiceFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	service.registry = &failingRegisterRegistry{registeredMetadata: registry}
	owner := Principal{Subject: "did:example:alice", Proof: "live-owner"}
	if _, err := service.Upload(ctx, owner, "image/png", bytes.NewReader([]byte("\x89PNG\r\n\x1a\nfails"))); !errors.Is(err, ErrDenied) {
		t.Fatalf("failing registration error: %v", err)
	}
	if len(objects.bytes) != 0 {
		t.Fatalf("failed registration left %d blob byte entries", len(objects.bytes))
	}
}

func TestPostPutBlobPolicyFailureRemovesCandidate(t *testing.T) {
	ctx := context.Background()
	repo, service, _, objects, registry, _ := newBlobServiceFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	service.policy = &denySecondUploadPolicy{}
	owner := Principal{Subject: "did:example:alice", Proof: "live-owner"}
	if _, err := service.Upload(ctx, owner, "image/png", bytes.NewReader([]byte("\x89PNG\r\n\x1a\ndenied"))); !errors.Is(err, ErrDenied) {
		t.Fatalf("second policy check error: %v", err)
	}
	if len(objects.bytes) != 0 {
		t.Fatalf("post-Put denial left %d blob byte entries", len(objects.bytes))
	}
	// The candidate metadata is removed as well, so quota and collection do
	// not retain a phantom upload.
	if len(registry.refs) != 0 {
		t.Fatalf("post-Put denial left %d registrations", len(registry.refs))
	}
}

func TestBlobListWorkIsBoundedByPage(t *testing.T) {
	ctx := context.Background()
	repo, service, _, _, registry, _ := newBlobServiceFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	owner := Principal{Subject: "did:example:alice", Proof: "live-owner"}
	writes := make([]Write, 0, 40)
	for i := 0; i < 40; i++ {
		ref, err := service.Upload(ctx, owner, "application/octet-stream", bytes.NewReader([]byte{byte(i), 1, 2, 3}))
		if err != nil {
			t.Fatal(err)
		}
		key := syntax.NewTIDFromInteger(uint64(1_000_000 + i)).String()
		writes = append(writes, Write{Action: CreateRecord, Path: "app.bsky.feed.post/" + key, Record: blobRecord(ref)})
	}
	if _, err := repo.Apply(ctx, Mutation{ID: "list", Rev: "3jqfcqzm3fo2k", Writes: writes}); err != nil {
		t.Fatal(err)
	}
	counted := &countingListRegistry{registeredMetadata: registry}
	service.registry = counted
	page, err := service.List(ctx, Principal{}, false, 1, "")
	if err != nil || len(page.Items) != 1 {
		t.Fatalf("list: %+v %v", page, err)
	}
	if counted.lists > 1 || counted.lookups != 0 {
		t.Fatalf("registry calls exceed one snapshot: lists=%d lookups=%d", counted.lists, counted.lookups)
	}
}

func TestFailedIdempotentBlobUploadKeepsExistingBytes(t *testing.T) {
	ctx := context.Background()
	repo, service, _, objects, registry, _ := newBlobServiceFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	owner := Principal{Subject: "did:example:alice", Proof: "live-owner"}
	payload := []byte("\x89PNG\r\n\x1a\nexisting")
	ref, err := service.Upload(ctx, owner, "image/png", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	service.policy = &denySecondUploadPolicy{}
	if _, err = service.Upload(ctx, owner, "image/png", bytes.NewReader(payload)); !errors.Is(err, ErrDenied) {
		t.Fatalf("idempotent denial error: %v", err)
	}
	if stored, err := objects.Get(ctx, "did:example:alice", ref.CID); err != nil || !bytes.Equal(stored, payload) {
		t.Fatalf("existing bytes removed: len=%d err=%v", len(stored), err)
	}
	if _, err = registry.Lookup(ctx, "did:example:alice", ref.CID); err != nil {
		t.Fatalf("existing registration removed: %v", err)
	}
}

type gatedSecondPolicy struct {
	entered chan struct{}
	release chan struct{}
	checks  int
}

func (p *gatedSecondPolicy) AuthorizeBlobUpload(context.Context, Principal, syntax.DID, string) error {
	p.checks++
	if p.checks <= 2 {
		return nil
	}
	close(p.entered)
	<-p.release
	return ErrDenied
}
func (p *gatedSecondPolicy) AuthorizeBlobRead(context.Context, syntax.DID) error { return nil }

func TestPostPutDenialKeepsBlobReferencedByAcceptedRecord(t *testing.T) {
	ctx := context.Background()
	repo, service, _, _, _, _ := newBlobServiceFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	payload := []byte("\x89PNG\r\n\x1a\nreferenced")
	ref := blobRefForTest(t, payload)
	policy := &gatedSecondPolicy{entered: make(chan struct{}), release: make(chan struct{})}
	service.policy = policy
	done := make(chan error, 1)
	go func() {
		_, err := service.Upload(ctx, Principal{Subject: "did:example:alice", Proof: "live-owner"}, "image/png", bytes.NewReader(payload))
		done <- err
	}()
	<-policy.entered
	path := "app.bsky.feed.post/3jqfcqzm3fo2k"
	if _, err := repo.Apply(ctx, Mutation{ID: "referenced", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: path, Record: blobRecord(ref)}}}); err != nil {
		t.Fatalf("record referencing in-flight blob: %v", err)
	}
	close(policy.release)
	if err := <-done; !errors.Is(err, ErrDenied) {
		t.Fatalf("upload denial: %v", err)
	}
	got, err := service.Get(ctx, ref.CID)
	if err != nil || !bytes.Equal(got.Bytes, payload) {
		t.Fatalf("accepted record lost blob: %v", err)
	}
}

type failAfterPutObjects struct {
	inner *registeredBytes
	err   error
}

func (o *failAfterPutObjects) Put(ctx context.Context, did syntax.DID, id cid.Cid, raw []byte) error {
	if err := o.inner.Put(ctx, did, id, raw); err != nil {
		return err
	}
	return o.err
}
func (o *failAfterPutObjects) Get(ctx context.Context, did syntax.DID, id cid.Cid) ([]byte, error) {
	return o.inner.Get(ctx, did, id)
}

func blobRefForTest(t *testing.T, payload []byte) BlobRef {
	t.Helper()
	id, err := cid.NewPrefixV1(cid.Raw, 0x12).Sum(payload)
	if err != nil {
		t.Fatal(err)
	}
	return BlobRef{CID: id, Size: int64(len(payload)), MIMEType: "image/png"}
}

func TestReducedBlobStoreDoesNotAccumulateMetadataOnFailedPut(t *testing.T) {
	ctx := context.Background()
	_, service, _, _, registry, _ := newBlobServiceFixture(t)
	repo := service.repo
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	service.objects = &failAfterPutObjects{inner: &registeredBytes{}, err: errors.New("put failed")}
	service.registry = registry
	service.policy = allowBlobPolicy{}
	if err := service.SetQuota(BlobQuota{MaxBlobs: 1}); err != nil {
		t.Fatal(err)
	}
	owner := Principal{Subject: "did:example:alice", Proof: "live-owner"}
	if _, err := service.Upload(ctx, owner, "image/png", bytes.NewReader([]byte("\x89PNG\r\n\x1a\nfirst"))); err == nil {
		t.Fatal("failed Put reported success")
	}
	if len(registry.refs) != 0 {
		t.Fatalf("failed Put left %d registrations", len(registry.refs))
	}
	if _, err := service.Upload(ctx, owner, "image/png", bytes.NewReader([]byte("\x89PNG\r\n\x1a\nsecond"))); errors.Is(err, ErrTooLarge) {
		t.Fatal("quota debt remained after failed Put")
	}
}

func TestSecondBlobsCollectorDoesNotRemoveInFlightUpload(t *testing.T) {
	ctx := context.Background()
	repo, service, _, objects, registry, _ := newBlobServiceFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	second, err := NewBlobs("did:example:alice", repo, allowBlobPolicy{})
	if err != nil {
		t.Fatal(err)
	}
	second.objects, second.registry = objects, registry
	if err = second.SetGCGrace(time.Hour); err != nil {
		t.Fatal(err)
	}
	second.remember(blobRefForTest(t, []byte("\x89PNG\r\n\x1a\ninflight")))
	entered := make(chan struct{}, 1)
	release := make(chan struct{})
	blocking := &blockingPutBytes{inner: objects, entered: entered, release: release}
	service.objects = blocking
	done := make(chan error, 1)
	go func() {
		_, err := service.Upload(ctx, Principal{Subject: "did:example:alice", Proof: "live-owner"}, "image/png", bytes.NewReader([]byte("\x89PNG\r\n\x1a\ninflight")))
		done <- err
	}()
	<-entered
	collectDone := make(chan error, 1)
	go func() {
		_, err := second.CollectSystem(ctx)
		collectDone <- err
	}()
	close(release)
	if err := <-done; err != nil {
		t.Fatalf("upload: %v", err)
	}
	if err := <-collectDone; err != nil {
		t.Fatalf("collect during upload: %v", err)
	}
	if len(objects.bytes) != 1 || len(registry.refs) != 1 {
		t.Fatalf("collector removed in-flight candidate: bytes=%d refs=%d", len(objects.bytes), len(registry.refs))
	}
}

type blockingPutBytes struct {
	inner   *registeredBytes
	entered chan struct{}
	release chan struct{}
}

func (b *blockingPutBytes) Put(ctx context.Context, did syntax.DID, id cid.Cid, raw []byte) error {
	select {
	case b.entered <- struct{}{}:
	default:
	}
	<-b.release
	return b.inner.Put(ctx, did, id, raw)
}
func (b *blockingPutBytes) Get(ctx context.Context, did syntax.DID, id cid.Cid) ([]byte, error) {
	return b.inner.Get(ctx, did, id)
}

func TestFailedExistingBlobReuploadKeepsBytesAndRegistration(t *testing.T) {
	ctx := context.Background()
	repo, service, _, objects, registry, _ := newBlobServiceFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	owner := Principal{Subject: "did:example:alice", Proof: "live-owner"}
	payload := []byte("\x89PNG\r\n\x1a\nreupload")
	ref, err := service.Upload(ctx, owner, "image/png", bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	service.objects = &failAfterPutObjects{inner: objects, err: errors.New("transient put failure")}
	if _, err = service.Upload(ctx, owner, "image/png", bytes.NewReader(payload)); err == nil || errors.Is(err, ErrDenied) {
		t.Fatalf("re-upload error: %v", err)
	}
	if stored, err := objects.Get(ctx, "did:example:alice", ref.CID); err != nil || !bytes.Equal(stored, payload) {
		t.Fatalf("existing bytes removed: len=%d err=%v", len(stored), err)
	}
	if _, err = registry.Lookup(ctx, "did:example:alice", ref.CID); err != nil {
		t.Fatalf("existing registration removed: %v", err)
	}
}

func TestBlobMissingListUsesSnapshotWithoutPerBlobLookup(t *testing.T) {
	ctx := context.Background()
	repo, service, _, _, registry, _ := newBlobServiceFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	owner := Principal{Subject: "did:example:alice", Proof: "live-owner"}
	var refs []BlobRef
	writes := make([]Write, 0, 3)
	for i, key := range []string{"3jqfcqzm3fo2k", "3jqfcqzm3fo2l", "3jqfcqzm3fo2m"} {
		ref, err := service.Upload(ctx, owner, "application/octet-stream", bytes.NewReader([]byte{byte(i), 1, 2, 3}))
		if err != nil {
			t.Fatal(err)
		}
		refs = append(refs, ref)
		writes = append(writes, Write{Action: CreateRecord, Path: "app.bsky.feed.post/" + key, Record: blobRecord(ref)})
	}
	if _, err := repo.Apply(ctx, Mutation{ID: "missing-list", Rev: "3jqfcqzm3fo2k", Writes: writes}); err != nil {
		t.Fatal(err)
	}
	for _, ref := range refs {
		if err := registry.Unregister(ctx, "did:example:alice", ref.CID); err != nil {
			t.Fatal(err)
		}
	}
	counted := &countingListRegistry{registeredMetadata: registry}
	service.registry = counted
	page, err := service.List(ctx, owner, true, 10, "")
	if err != nil || len(page.Items) != len(refs) {
		t.Fatalf("missing page: %+v %v", page, err)
	}
	if counted.lookups != 0 || counted.lists != 1 {
		t.Fatalf("missing inventory issued per-row lookups=%d lists=%d", counted.lookups, counted.lists)
	}
}

func TestBlobPublicListDoesNotLookupEveryUnregisteredReference(t *testing.T) {
	ctx := context.Background()
	repo, service, _, _, registry, _ := newBlobServiceFixture(t)
	if _, err := repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	owner := Principal{Subject: "did:example:alice", Proof: "live-owner"}
	var refs []BlobRef
	writes := make([]Write, 0, 40)
	for i := 0; i < 40; i++ {
		ref, err := service.Upload(ctx, owner, "application/octet-stream", bytes.NewReader([]byte{byte(i), 9, 9, 9}))
		if err != nil {
			t.Fatal(err)
		}
		refs = append(refs, ref)
		key := syntax.NewTIDFromInteger(uint64(2_000_000 + i)).String()
		writes = append(writes, Write{Action: CreateRecord, Path: "app.bsky.feed.post/" + key, Record: blobRecord(ref)})
	}
	if _, err := repo.Apply(ctx, Mutation{ID: "sparse-public", Rev: "3jqfcqzm3fo2k", Writes: writes}); err != nil {
		t.Fatal(err)
	}
	for _, ref := range refs {
		if err := registry.Unregister(ctx, "did:example:alice", ref.CID); err != nil {
			t.Fatal(err)
		}
	}
	counted := &countingListRegistry{registeredMetadata: registry}
	service.registry = counted
	page, err := service.List(ctx, Principal{}, false, 1, "")
	if err != nil || len(page.Items) != 0 {
		t.Fatalf("sparse public page: %+v %v", page, err)
	}
	if counted.lookups != 0 || counted.lists != 1 {
		t.Fatalf("sparse public page issued per-reference lookups=%d lists=%d", counted.lookups, counted.lists)
	}
}
