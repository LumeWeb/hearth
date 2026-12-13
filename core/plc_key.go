package core

import (
	"bytes"
	"context"

	indigorepo "github.com/bluesky-social/indigo/atproto/repo"
	"github.com/bluesky-social/indigo/atproto/syntax"
)

// VerifiedSigningKey binds the caller's current key to the complete accepted
// signed repository. It does not assert independently published DID ownership.
func (r *Repository) VerifiedSigningKey(ctx context.Context) (syntax.DID, string, Head, error) {
	if r == nil {
		return "", "", Head{}, ErrInvalid
	}
	snapshot, err := r.currentSigned(ctx)
	if err != nil {
		return "", "", Head{}, err
	}
	key, err := r.signer.PublicKey(ctx)
	if err != nil {
		return "", "", Head{}, err
	}
	if key == nil {
		return "", "", Head{}, ErrInvalid
	}
	raw, err := r.checkedBlock(ctx, snapshot.Head.Commit)
	if err != nil {
		return "", "", Head{}, err
	}
	var commit indigorepo.Commit
	reader := bytes.NewReader(raw)
	if err = commit.UnmarshalCBOR(reader); err != nil || reader.Len() != 0 || commit.VerifyStructure() != nil || commit.DID != r.did.String() || commit.Rev != snapshot.Head.Rev.String() || !commit.Data.Equals(snapshot.Head.Data) || commit.VerifySignature(key) != nil {
		return "", "", Head{}, ErrInvalid
	}
	if err = ctx.Err(); err != nil {
		return "", "", Head{}, err
	}
	return r.did, key.DIDKey(), snapshot.Head, nil
}
