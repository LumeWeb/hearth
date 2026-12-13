package core

import (
	"context"
	"errors"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
)

// The lifecycle interfaces are additive. Existing BlobObjects and
// BlobRegistry implementations keep compiling; an embedding that supplies
// them gains bounded usage accounting and garbage collection.
type BlobLister interface {
	List(context.Context, syntax.DID) ([]BlobRef, error)
}

type BlobDeleter interface {
	Delete(context.Context, syntax.DID, cid.Cid) error
}

type BlobUnregisterer interface {
	Unregister(context.Context, syntax.DID, cid.Cid) error
}

type BlobUsage interface {
	Usage(context.Context, syntax.DID) (count int64, bytes int64, err error)
}

// BlobUploadedAt exposes the durable registration time when an embedding has
// one. It lets collection apply the same grace interval across process
// restarts; a zero time means the age is unknown.
type BlobUploadedAt interface {
	UploadedAt(context.Context, syntax.DID, cid.Cid) (time.Time, error)
}

// BlobQuota bounds retained uploads. Zero means the corresponding dimension
// is unbounded.
type BlobQuota struct {
	MaxBlobs int
	MaxBytes int64
}

// DefaultMaxBlobs and DefaultMaxBlobBytes bound new uploads even when the
// embedding supplies no Usage implementation. SetQuota may raise or disable
// them explicitly.
const (
	DefaultMaxBlobs     = 100_000
	DefaultMaxBlobBytes = 10 << 30
)

func DefaultBlobQuota() BlobQuota {
	return BlobQuota{MaxBlobs: DefaultMaxBlobs, MaxBytes: DefaultMaxBlobBytes}
}

func (b *Blobs) remember(ref BlobRef) {
	b.knownMu.Lock()
	if b.known == nil {
		b.known = map[cid.Cid]int64{}
	}
	if b.uploaded == nil {
		b.uploaded = map[cid.Cid]time.Time{}
	}
	b.known[ref.CID] = ref.Size
	b.uploaded[ref.CID] = time.Now()
	b.knownMu.Unlock()
}

func (b *Blobs) forget(id cid.Cid) {
	b.knownMu.Lock()
	delete(b.known, id)
	delete(b.uploaded, id)
	b.knownMu.Unlock()
}

func (b *Blobs) isRecent(ctx context.Context, id cid.Cid) bool {
	b.knownMu.Lock()
	at, ok := b.uploaded[id]
	grace := b.grace
	b.knownMu.Unlock()
	if ok && grace > 0 && time.Since(at) < grace {
		return true
	}
	if grace > 0 {
		if ages, found := b.registry.(BlobUploadedAt); found {
			if registered, err := ages.UploadedAt(ctx, b.did, id); err == nil && !registered.IsZero() && time.Since(registered) < grace {
				return true
			}
		}
	}
	return false
}

func (b *Blobs) knownUsage() (int64, int64, bool) {
	b.knownMu.Lock()
	defer b.knownMu.Unlock()
	var bytes int64
	for _, size := range b.known {
		bytes += size
	}
	return int64(len(b.known)), bytes, true
}

// SetGCGrace keeps just-uploaded but not-yet-referenced blobs from being
// collected before a client can write the record that references them.
func (s *Blobs) SetGCGrace(d time.Duration) error {
	if d < 0 {
		return ErrInvalid
	}
	s.knownMu.Lock()
	s.grace = d
	s.knownMu.Unlock()
	return nil
}

func (s *Blobs) SetQuota(q BlobQuota) error {
	if q.MaxBlobs < 0 || q.MaxBytes < 0 {
		return ErrInvalid
	}
	s.quotaMu.Lock()
	s.quota = q
	s.quotaMu.Unlock()
	return nil
}

func (s *Blobs) quotaSnapshot() BlobQuota {
	s.quotaMu.RLock()
	defer s.quotaMu.RUnlock()
	return s.quota
}

func (s *Blobs) usage(ctx context.Context) (int64, int64, bool, error) {
	for _, candidate := range []any{s.registry, s.objects} {
		if usage, ok := candidate.(BlobUsage); ok {
			count, bytes, err := usage.Usage(ctx, s.did)
			return count, bytes, true, err
		}
	}
	count, bytes, _ := s.knownUsage()
	return count, bytes, true, nil
}

func (s *Blobs) checkQuota(ctx context.Context, ref BlobRef) (bool, error) {
	if _, err := s.registry.Lookup(ctx, s.did, ref.CID); err == nil {
		return true, nil
	} else if !errors.Is(err, ErrNotFound) {
		return false, err
	}
	quota := s.quotaSnapshot()
	if quota.MaxBlobs == 0 && quota.MaxBytes == 0 {
		return false, nil
	}
	count, bytes, available, err := s.usage(ctx)
	if err != nil || !available {
		return false, err
	}
	if count < 0 || bytes < 0 || ref.Size < 0 {
		return false, ErrInvalid
	}
	if quota.MaxBlobs > 0 && count >= int64(quota.MaxBlobs) {
		return false, ErrTooLarge
	}
	if quota.MaxBytes > 0 && (bytes > quota.MaxBytes || ref.Size > quota.MaxBytes-bytes) {
		return false, ErrTooLarge
	}
	return false, nil
}

// discardCandidate best-effort removes bytes and metadata for a newly
// registered upload that failed before acceptance. The registration is kept
// whenever bytes cannot be removed, so collection can still discover them.
func (s *Blobs) discardCandidate(ctx context.Context, ref BlobRef) error {
	cleanup := context.WithoutCancel(ctx)
	// Serialize with accepted writes before deciding the candidate is unused.
	// Holding blockMu through deletion prevents a record from being accepted
	// between the association check and removal.
	s.repo.blockMu.Lock()
	defer s.repo.blockMu.Unlock()
	if _, associated, err := s.association(cleanup, ref.CID); err != nil {
		s.remember(ref)
		return err
	} else if associated {
		return nil
	}
	deleter, canDelete := s.objects.(BlobDeleter)
	if !canDelete {
		return nil
	}
	if err := deleter.Delete(cleanup, s.did, ref.CID); err != nil && !errors.Is(err, ErrNotFound) {
		s.remember(ref)
		return err
	}
	if unregister, ok := s.registry.(BlobUnregisterer); ok {
		if err := unregister.Unregister(cleanup, s.did, ref.CID); err != nil && !errors.Is(err, ErrNotFound) {
			s.remember(ref)
			return err
		}
	}
	s.forget(ref.CID)
	return nil
}

// Collect removes registered uploads that no current signed record references.
// The policy must authorize owner inventory access. It also requires byte
// deletion and metadata unregistration; a lister without both is rejected
// rather than silently reporting success.
func (s *Blobs) Collect(ctx context.Context, p Principal) (int, error) {
	if s == nil || s.policy == nil || s.repo == nil {
		return 0, ErrInvalid
	}
	if p.Subject != s.did || p.Proof == "" {
		return 0, ErrDenied
	}
	owner, ok := s.policy.(BlobInventoryAuthorizer)
	if !ok {
		return 0, ErrDenied
	}
	if err := owner.AuthorizeBlobInventory(ctx, p, s.did, true); err != nil {
		return 0, err
	}
	return s.collect(ctx)
}

// CollectSystem is the trusted-embedding GC entry point. It has no caller
// principal, so it must only be reached from host-owned maintenance code, never
// from an XRPC route.
func (s *Blobs) CollectSystem(ctx context.Context) (int, error) {
	if s == nil || s.repo == nil {
		return 0, ErrInvalid
	}
	return s.collect(ctx)
}

func (s *Blobs) collect(ctx context.Context) (int, error) {
	// Keep the same lock order as Upload: per-service uploadMu, then the
	// repository-wide blob lock, then the shared block lock. The repository
	// lock prevents another Blobs value from collecting an in-flight upload.
	s.uploadMu.Lock()
	defer s.uploadMu.Unlock()
	s.repo.blobOpMu.Lock()
	defer s.repo.blobOpMu.Unlock()
	s.repo.blockMu.Lock()
	defer s.repo.blockMu.Unlock()
	lister, ok := s.registry.(BlobLister)
	if !ok {
		return 0, ErrInvalid
	}
	deleter, canDelete := s.objects.(BlobDeleter)
	unregister, canUnregister := s.registry.(BlobUnregisterer)
	if !canDelete || !canUnregister {
		return 0, ErrInvalid
	}
	selected, err := s.repo.currentSigned(ctx)
	if err != nil {
		return 0, err
	}
	index, err := s.repo.currentBlobs(ctx, selected)
	if err != nil {
		return 0, err
	}
	refs, err := lister.List(ctx, s.did)
	if err != nil {
		return 0, err
	}
	removed := 0
	for _, ref := range refs {
		if err = ctx.Err(); err != nil {
			return removed, err
		}
		if _, associated := index.lookup(ref.CID); associated || s.isRecent(ctx, ref.CID) {
			continue
		}
		if err = deleter.Delete(ctx, s.did, ref.CID); err != nil && !errors.Is(err, ErrNotFound) {
			return removed, err
		}
		if err = unregister.Unregister(ctx, s.did, ref.CID); err != nil && !errors.Is(err, ErrNotFound) {
			return removed, err
		}
		s.forget(ref.CID)
		removed++
	}
	return removed, ctx.Err()
}

// BlobAssociationLookup lets an embedding answer blob-to-record lookups from
// its own index. When absent, Blobs falls back to a per-head cache built once
// from the accepted tree.
type BlobAssociationLookup interface {
	LookupBlobAssociation(context.Context, syntax.DID, cid.Cid) (BlobRef, string, bool, error)
}
