package core

import (
	"context"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
)

// Migration proof cannot mint arbitrary methods or audiences. Caller-supplied
// destination and session policy are independent of locally held signing keys.
type MigrationServiceAuth struct {
	repo        *Repository
	destination string
	policy      LifecyclePolicy
}

func NewMigrationServiceAuth(repo *Repository, destination string, policy LifecyclePolicy) (*MigrationServiceAuth, error) {
	if repo == nil || repo.signer == nil || repo.authority == nil || policy == nil || !ValidServiceAudience(destination) || destination == repo.did.String() {
		return nil, ErrInvalid
	}
	return &MigrationServiceAuth{repo: repo, destination: destination, policy: policy}, nil
}
func (s *MigrationServiceAuth) Issue(ctx context.Context, p Principal, audience string, method syntax.NSID, expiry int64) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if s == nil || s.repo == nil || s.policy == nil || p.Subject != s.repo.did || p.Proof == "" || audience != s.destination || method != "com.atproto.server.createAccount" {
		return "", ErrDenied
	}
	now := time.Now().Unix()
	if expiry == 0 {
		expiry = now + 60
	}
	if expiry <= now || expiry > now+3600 {
		return "", ErrInvalid
	}
	authorize := s.policy.AuthorizeOwner
	if privileged, ok := s.policy.(PrivilegedLifecyclePolicy); ok {
		authorize = privileged.AuthorizePrivileged
	}
	if err := authorize(ctx, p, s.repo.did); err != nil {
		return "", err
	}
	if err := s.policy.VerifyPublishedIdentity(ctx, s.repo.did); err != nil {
		return "", err
	}
	before, err := s.repo.GetHead(ctx)
	if err != nil {
		return "", err
	}
	token, err := signServiceAuthUntil(ctx, s.repo.signer, s.repo.did, s.destination, method, expiry)
	if err != nil {
		return "", err
	}
	after, err := s.repo.GetHead(ctx)
	if err != nil {
		return "", err
	}
	if before != after {
		return "", ErrConflict
	}
	if err = s.policy.VerifyPublishedIdentity(ctx, s.repo.did); err != nil {
		return "", err
	}
	if err = authorize(ctx, p, s.repo.did); err != nil {
		return "", err
	}
	return token, ctx.Err()
}
