package core

import (
	"context"

	"github.com/bluesky-social/indigo/atproto/syntax"
)

// Owner proof is renewed per call. Reactivation also requires an independent
// current published identity, not merely a configured claim.
type LifecyclePolicy interface {
	AuthorizeOwner(context.Context, Principal, syntax.DID) error
	VerifyPublishedIdentity(context.Context, syntax.DID) error
}

// PrivilegedLifecyclePolicy is an optional extension for hosts that distinguish
// owner sessions from app passwords allowed to request service-auth proofs.
type PrivilegedLifecyclePolicy interface {
	AuthorizePrivileged(context.Context, Principal, syntax.DID) error
}

type LifecycleService struct {
	repo   *Repository
	actor  ActorLifecycle
	policy LifecyclePolicy
}

func NewLifecycleService(repo *Repository, policy LifecyclePolicy) (*LifecycleService, error) {
	if repo == nil || policy == nil {
		return nil, ErrInvalid
	}
	actor, ok := repo.authority.(ActorLifecycle)
	if !ok {
		return nil, ErrInvalid
	}
	return &LifecycleService{repo: repo, actor: actor, policy: policy}, nil
}
func (s *LifecycleService) owner(ctx context.Context, p Principal) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || s.repo == nil || s.actor == nil || s.policy == nil {
		return ErrInvalid
	}
	if p.Subject != s.repo.did || p.Proof == "" {
		return ErrDenied
	}
	if err := s.policy.AuthorizeOwner(ctx, p, s.repo.did); err != nil {
		return err
	}
	return ctx.Err()
}
func (s *LifecycleService) Status(ctx context.Context, p Principal) (AccountPhase, error) {
	if err := s.owner(ctx, p); err != nil {
		return "", err
	}
	return s.actor.Status(ctx)
}
func (s *LifecycleService) Deactivate(ctx context.Context, p Principal) error {
	if err := s.owner(ctx, p); err != nil {
		return err
	}
	phase, err := s.actor.Status(ctx)
	if err != nil {
		return err
	}
	if phase == AccountDeactivated {
		return ctx.Err()
	}
	if phase != AccountActive {
		return ErrInvalid
	}
	return s.actor.Transition(ctx, AccountActive, AccountDeactivated)
}
func (s *LifecycleService) Reactivate(ctx context.Context, p Principal) error {
	if err := s.owner(ctx, p); err != nil {
		return err
	}
	phase, err := s.actor.Status(ctx)
	if err != nil {
		return err
	}
	if phase == AccountActive {
		return ctx.Err()
	}
	if phase != AccountDeactivated {
		return ErrInvalid
	}
	if err = s.policy.VerifyPublishedIdentity(ctx, s.repo.did); err != nil {
		return err
	}
	if err = ctx.Err(); err != nil {
		return err
	}
	return s.actor.Transition(ctx, AccountDeactivated, AccountActive)
}
