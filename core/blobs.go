package core

import (
	"context"
	"errors"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
)

type BlobPolicy interface {
	// AuthorizeBlobUpload can run while the repository blob lock is held. It
	// must not synchronously call Collect or CollectSystem on the same
	// repository, which would wait for that lock.
	AuthorizeBlobUpload(context.Context, Principal, syntax.DID, string) error
	AuthorizeBlobRead(context.Context, syntax.DID) error
}

type BlobResult struct {
	Ref   BlobRef
	Bytes []byte
}

type Blobs struct {
	did      syntax.DID
	repo     *Repository
	objects  BlobObjects
	registry BlobRegistry
	policy   BlobPolicy
	quotaMu  sync.RWMutex
	uploadMu sync.Mutex
	quota    BlobQuota
	knownMu  sync.Mutex
	known    map[cid.Cid]int64
	uploaded map[cid.Cid]time.Time
	grace    time.Duration
}

func NewBlobs(did syntax.DID, repo *Repository, policy BlobPolicy) (*Blobs, error) {
	if repo == nil || repo.did != did || repo.blobObjects == nil || repo.blobRegistry == nil || policy == nil {
		return nil, ErrInvalid
	}
	return &Blobs{did: did, repo: repo, objects: repo.blobObjects, registry: repo.blobRegistry, policy: policy, quota: DefaultBlobQuota(), known: map[cid.Cid]int64{}, uploaded: map[cid.Cid]time.Time{}, grace: time.Hour}, nil
}

// Upload stages actor-scoped immutable content and independent metadata; it
// neither advances a signed head nor grants public visibility. Caller closes
// the body. A policy check is renewed after sniffing and before registration.
func (s *Blobs) Upload(ctx context.Context, p Principal, declared string, body io.Reader) (BlobRef, error) {
	if err := ctx.Err(); err != nil {
		return BlobRef{}, err
	}
	if s == nil || s.policy == nil || body == nil {
		return BlobRef{}, ErrInvalid
	}
	if p.Subject != s.did || p.Proof == "" {
		return BlobRef{}, ErrDenied
	}
	if declared == "" || declared == "*/*" {
		declared = "application/octet-stream"
	}
	media, err := normalizeBlobMIME(declared)
	if err != nil {
		return BlobRef{}, err
	}
	if err = s.policy.AuthorizeBlobUpload(ctx, p, s.did, media); err != nil {
		return BlobRef{}, err
	}
	data, err := io.ReadAll(io.LimitReader(body, MaxBlobUploadBytes+1))
	if err != nil {
		var oversized *http.MaxBytesError
		if errors.As(err, &oversized) {
			return BlobRef{}, ErrTooLarge
		}
		return BlobRef{}, err
	}
	if len(data) > MaxBlobUploadBytes {
		return BlobRef{}, ErrTooLarge
	}
	detected := http.DetectContentType(data)
	if detected != "application/octet-stream" {
		media, err = normalizeBlobMIME(detected)
		if err != nil {
			return BlobRef{}, err
		}
	}
	if err = s.policy.AuthorizeBlobUpload(ctx, p, s.did, media); err != nil {
		return BlobRef{}, err
	}
	id, err := cid.NewPrefixV1(cid.Raw, multihash.SHA2_256).Sum(data)
	if err != nil {
		return BlobRef{}, err
	}
	ref := BlobRef{CID: id, Size: int64(len(data)), MIMEType: media}
	s.uploadMu.Lock()
	defer s.uploadMu.Unlock()
	// blobOpMu serializes uploads and collection across Blobs values sharing
	// this repository. uploadMu alone only protects one service instance.
	s.repo.blobOpMu.Lock()
	defer s.repo.blobOpMu.Unlock()
	existing, err := s.checkQuota(ctx, ref)
	if err != nil {
		return BlobRef{}, err
	}
	_, canDelete := s.objects.(BlobDeleter)
	_, canUnregister := s.registry.(BlobUnregisterer)
	cleanupCapable := canDelete && canUnregister
	// Only a store that can both delete bytes and unregister metadata gets the
	// register-before-Put ordering. Reduced stores use Put first so a failed
	// upload cannot leave permanent metadata or quota debt it cannot remove.
	if cleanupCapable && !existing {
		if err = s.registry.Register(ctx, s.did, ref); err != nil {
			return BlobRef{}, err
		}
	}
	fail := func(cause error) error {
		if existing {
			return cause
		}
		if cleanupErr := s.discardCandidate(ctx, ref); cleanupErr != nil {
			return errors.Join(cause, cleanupErr)
		}
		return cause
	}
	if err = s.objects.Put(ctx, s.did, id, data); err != nil {
		return BlobRef{}, fail(err)
	}
	// Mark the candidate recent before the second policy check. Collection is
	// serialized by blobOpMu, so it cannot observe the registration between the
	// two steps and mistake a just-uploaded blob for an abandoned one.
	s.remember(ref)
	if err = s.policy.AuthorizeBlobUpload(ctx, p, s.did, media); err != nil {
		return BlobRef{}, fail(err)
	}
	if !cleanupCapable || existing {
		if err = s.registry.Register(ctx, s.did, ref); err != nil {
			return BlobRef{}, fail(err)
		}
	}
	return ref, ctx.Err()
}

func (s *Blobs) association(ctx context.Context, id cid.Cid) (BlobRef, bool, error) {
	for _, candidate := range []any{s.objects, s.registry} {
		if index, ok := candidate.(BlobAssociationLookup); ok {
			ref, _, found, err := index.LookupBlobAssociation(ctx, s.did, id)
			return ref, found, err
		}
	}
	head, err := s.repo.currentHead(ctx)
	if err != nil {
		return BlobRef{}, false, err
	}
	if ref, found, hit := s.repo.blobLookupCached(head.Head, id); hit {
		return ref, found, nil
	}
	selected, err := s.repo.currentSigned(ctx)
	if err != nil {
		return BlobRef{}, false, err
	}
	return s.repo.blobLookup(ctx, selected, id)
}

// Get requires a currently accepted signed record association. The
// per-head association index makes the lookup independent of repository size
// after its first observation; an uploaded but unreferenced blob remains
// private even when its bytes and registration have been acknowledged.
func (s *Blobs) Get(ctx context.Context, id cid.Cid) (BlobResult, error) {
	if err := ctx.Err(); err != nil {
		return BlobResult{}, err
	}
	if s == nil || s.policy == nil || !validBlobCID(id) {
		return BlobResult{}, ErrInvalid
	}
	if err := s.policy.AuthorizeBlobRead(ctx, s.did); err != nil {
		return BlobResult{}, err
	}
	ref, associated, err := s.association(ctx, id)
	if err != nil {
		return BlobResult{}, err
	}
	if !associated {
		return BlobResult{}, ErrBlobUnavailable
	}
	data, err := s.repo.verifiedBlob(ctx, ref)
	if err != nil {
		return BlobResult{}, err
	}
	return BlobResult{Ref: ref, Bytes: data}, ctx.Err()
}
