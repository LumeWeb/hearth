package core

import (
	"context"
	"errors"
	"mime"
	"sort"
	"strings"

	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
)

const MaxBlobUploadBytes = 5 << 20

var ErrBlobUnavailable = errors.New("blob is not registered or associated")

type BlobRef struct {
	CID      cid.Cid
	Size     int64
	MIMEType string
}

func validBlobCID(id cid.Cid) bool {
	if !id.Defined() {
		return false
	}
	prefix := id.Prefix()
	return prefix.Version == 1 && prefix.Codec == cid.Raw && prefix.MhType == multihash.SHA2_256 && prefix.MhLength == 32
}

func normalizeBlobMIME(declared string) (string, error) {
	media, _, err := mime.ParseMediaType(declared)
	if err != nil || !strings.Contains(media, "/") || strings.Contains(media, "*") {
		return "", ErrInvalid
	}
	return media, nil
}

func (b BlobRef) Validate() error {
	if !validBlobCID(b.CID) || b.Size < 0 || b.Size > 9007199254740991 {
		return ErrInvalid
	}
	media, err := normalizeBlobMIME(b.MIMEType)
	if err != nil || media != b.MIMEType {
		return ErrInvalid
	}
	return nil
}

// Blob bytes and upload registrations have separate owners. A registration
// alone cannot make unreferenced content public.
type BlobObjects interface {
	Put(context.Context, syntax.DID, cid.Cid, []byte) error
	Get(context.Context, syntax.DID, cid.Cid) ([]byte, error)
}
type BlobRegistry interface {
	Register(context.Context, syntax.DID, BlobRef) error
	Lookup(context.Context, syntax.DID, cid.Cid) (BlobRef, error)
}

func NewBlobRepository(did syntax.DID, blocks Blocks, actor Authority, signer Signer, schema SchemaValidator, objects BlobObjects, registry BlobRegistry) (*Repository, error) {
	if objects == nil || registry == nil {
		return nil, ErrInvalid
	}
	r, err := NewValidatedRepository(did, blocks, actor, signer, schema)
	if err != nil {
		return nil, err
	}
	r.blobObjects, r.blobRegistry = objects, registry
	return r, nil
}

func extractBlobRefs(record map[string]any) ([]BlobRef, error) {
	found := map[string]BlobRef{}
	for _, blob := range atdata.ExtractBlobs(record) {
		ref := BlobRef{CID: blob.Ref.CID(), Size: blob.Size, MIMEType: blob.MimeType}
		if ref.Validate() != nil {
			return nil, ErrInvalid
		}
		key := ref.CID.String()
		if prior, ok := found[key]; ok && prior != ref {
			return nil, ErrInvalid
		}
		found[key] = ref
	}
	out := make([]BlobRef, 0, len(found))
	for _, ref := range found {
		out = append(out, ref)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CID.String() < out[j].CID.String() })
	return out, nil
}

func (r *Repository) verifiedBlob(ctx context.Context, ref BlobRef) ([]byte, error) {
	if r.blobRegistry == nil || r.blobObjects == nil || ref.Validate() != nil {
		return nil, ErrBlobUnavailable
	}
	registered, err := r.blobRegistry.Lookup(ctx, r.did, ref.CID)
	if errors.Is(err, ErrNotFound) {
		return nil, ErrBlobUnavailable
	}
	if err != nil {
		return nil, err
	}
	if registered != ref || registered.Validate() != nil {
		return nil, ErrBlobUnavailable
	}
	data, err := r.blobObjects.Get(ctx, r.did, ref.CID)
	if errors.Is(err, ErrNotFound) {
		return nil, ErrBlobUnavailable
	}
	if err != nil {
		return nil, err
	}
	if len(data) > MaxBlobUploadBytes || int64(len(data)) != ref.Size {
		return nil, ErrBlobUnavailable
	}
	actual, err := ref.CID.Prefix().Sum(data)
	if err != nil || !actual.Equals(ref.CID) {
		return nil, ErrBlobUnavailable
	}
	return append([]byte(nil), data...), ctx.Err()
}

func (r *Repository) validateBlobRecord(ctx context.Context, record map[string]any) error {
	refs, err := extractBlobRefs(record)
	if err != nil {
		return err
	}
	for _, ref := range refs {
		if _, err := r.verifiedBlob(ctx, ref); err != nil {
			return err
		}
	}
	return ctx.Err()
}
