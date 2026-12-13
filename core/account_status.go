package core

import (
	"bytes"
	"context"
	"io"

	"github.com/bluesky-social/indigo/atproto/syntax"
	car "github.com/ipld/go-car"
)

// Diagnostics observe independent owners; these counts are not a cross-store
// snapshot and cannot replace migration or identity publication guards.
type BlobRegistrationCounter interface {
	ImportedBlobCount(context.Context, syntax.DID) (int64, error)
}
type AccountIdentityInspector interface {
	ValidHostedIdentity(context.Context, syntax.DID) (bool, error)
}
type AccountOwnerPolicy interface {
	AuthorizeOwner(context.Context, Principal, syntax.DID) error
}
type AccountStatus struct {
	Activated          bool   `json:"activated"`
	ValidDID           bool   `json:"validDid"`
	RepoCommit         string `json:"repoCommit"`
	RepoRev            string `json:"repoRev"`
	RepoBlocks         int64  `json:"repoBlocks"`
	IndexedRecords     int64  `json:"indexedRecords"`
	PrivateStateValues int64  `json:"privateStateValues"`
	ExpectedBlobs      int64  `json:"expectedBlobs"`
	ImportedBlobs      int64  `json:"importedBlobs"`
}
type AccountStatusService struct {
	repo     *Repository
	phase    ActorLifecycle
	blobs    *Blobs
	imports  BlobRegistrationCounter
	identity AccountIdentityInspector
	owner    AccountOwnerPolicy
}

func NewAccountStatusService(repo *Repository, blobs *Blobs, imports BlobRegistrationCounter, identity AccountIdentityInspector, owner AccountOwnerPolicy) (*AccountStatusService, error) {
	if repo == nil || blobs == nil || blobs.repo != repo || imports == nil || identity == nil || owner == nil {
		return nil, ErrInvalid
	}
	phase, ok := repo.authority.(ActorLifecycle)
	if !ok {
		return nil, ErrInvalid
	}
	return &AccountStatusService{repo: repo, phase: phase, blobs: blobs, imports: imports, identity: identity, owner: owner}, nil
}

func (s *AccountStatusService) Check(ctx context.Context, p Principal) (AccountStatus, error) {
	if err := ctx.Err(); err != nil {
		return AccountStatus{}, err
	}
	if s == nil || s.repo == nil {
		return AccountStatus{}, ErrInvalid
	}
	if p.Subject != s.repo.did || p.Proof == "" {
		return AccountStatus{}, ErrDenied
	}
	if err := s.owner.AuthorizeOwner(ctx, p, s.repo.did); err != nil {
		return AccountStatus{}, err
	}
	phase, err := s.phase.Status(ctx)
	if err != nil {
		return AccountStatus{}, err
	}
	if phase == AccountPrepared {
		return AccountStatus{}, ErrDenied
	}
	selected, archive, err := s.repo.currentSignedCAR(ctx)
	if err != nil {
		return AccountStatus{}, err
	}
	reader, err := car.NewCarReader(bytes.NewReader(archive))
	if err != nil {
		return AccountStatus{}, err
	}
	var blockCount int64
	for {
		_, err = reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return AccountStatus{}, err
		}
		blockCount++
		if blockCount > 100000 {
			return AccountStatus{}, ErrInvalid
		}
	}
	expected, err := s.blobs.ExpectedCount(ctx, p)
	if err != nil {
		return AccountStatus{}, err
	}
	imported, err := s.imports.ImportedBlobCount(ctx, s.repo.did)
	if err != nil {
		return AccountStatus{}, err
	}
	valid, err := s.identity.ValidHostedIdentity(ctx, s.repo.did)
	if err != nil {
		return AccountStatus{}, err
	}
	if err = s.owner.AuthorizeOwner(ctx, p, s.repo.did); err != nil {
		return AccountStatus{}, err
	}
	after, err := s.phase.Status(ctx)
	if err != nil {
		return AccountStatus{}, err
	}
	if after != phase {
		return AccountStatus{}, ErrConflict
	}
	latest, err := s.repo.authority.Current(ctx)
	if err != nil {
		return AccountStatus{}, err
	}
	if latest.Head != selected.Head {
		return AccountStatus{}, ErrConflict
	}
	return AccountStatus{
		Activated: phase == AccountActive, ValidDID: valid,
		RepoCommit: selected.Head.Commit.String(), RepoRev: selected.Head.Rev.String(), RepoBlocks: blockCount,
		IndexedRecords: int64(len(selected.Records)), ExpectedBlobs: expected, ImportedBlobs: imported,
	}, ctx.Err()
}
