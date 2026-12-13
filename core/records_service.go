package core

import (
	"context"

	"github.com/bluesky-social/indigo/atproto/syntax"
)

// Principal contains the host's reference to a live grant, not a bearer
// credential or an authorization decision. A service renews policy on each
// protected call, including a retry of an already accepted request.
type Principal struct {
	Subject syntax.DID
	Proof   string
}

type RecordPolicy interface {
	AuthorizeWrite(context.Context, Principal, syntax.DID) error
	AuthorizeRead(context.Context, Principal, syntax.DID) error
}

// MutationPolicy is optional for hosts that issue collection-scoped grants.
type MutationPolicy interface {
	AuthorizeMutation(context.Context, Principal, syntax.DID, []Write) error
}

type RecordService struct {
	repo   *Repository
	policy RecordPolicy
}

func NewRecordService(repo *Repository, policy RecordPolicy) (*RecordService, error) {
	if repo == nil || repo.schema == nil || policy == nil {
		return nil, ErrInvalid
	}
	return &RecordService{repo: repo, policy: policy}, nil
}

func (s *RecordService) Apply(ctx context.Context, p Principal, input Mutation) (MutationResult, error) {
	if err := ctx.Err(); err != nil {
		return MutationResult{}, err
	}
	if s == nil || s.repo == nil || s.policy == nil {
		return MutationResult{}, ErrInvalid
	}
	if p.Subject != s.repo.did || p.Proof == "" {
		return MutationResult{}, ErrDenied
	}
	if err := s.policy.AuthorizeWrite(ctx, p, s.repo.did); err != nil {
		return MutationResult{}, err
	}
	if scoped, ok := s.policy.(MutationPolicy); ok {
		if err := scoped.AuthorizeMutation(ctx, p, s.repo.did, input.Writes); err != nil {
			return MutationResult{}, err
		}
	}
	if err := ctx.Err(); err != nil {
		return MutationResult{}, err
	}
	return s.repo.Apply(ctx, input)
}
