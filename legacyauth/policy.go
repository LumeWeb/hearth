package legacyauth

import (
	"context"

	"github.com/bluesky-social/indigo/atproto/syntax"
	core "go.lumeweb.com/hearth/core"
	"go.lumeweb.com/hearth/preferences"
	"go.lumeweb.com/hearth/stream"
)

// Policy joins separately owned live credential and actor-lifecycle state.
// A string proof is a reference, never an authorization decision by itself.
type Policy struct {
	actor     syntax.DID
	auth      *Authority
	lifecycle core.ActorLifecycle
	published func(context.Context, syntax.DID) error
}

var _ core.RecordPolicy = (*Policy)(nil)
var _ core.LifecyclePolicy = (*Policy)(nil)
var _ core.BlobPolicy = (*Policy)(nil)
var _ core.BlobInventoryAuthorizer = (*Policy)(nil)
var _ preferences.PreferenceAuthorizer = (*Policy)(nil)
var _ stream.SubscribePolicy = (*Policy)(nil)

func NewPolicy(auth *Authority, lifecycle core.ActorLifecycle, published func(context.Context, syntax.DID) error) (*Policy, error) {
	if auth == nil || lifecycle == nil || published == nil {
		return nil, core.ErrInvalid
	}
	did, _ := auth.Actor()
	if _, err := syntax.ParseDID(did.String()); err != nil {
		return nil, core.ErrInvalid
	}
	return &Policy{actor: did, auth: auth, lifecycle: lifecycle, published: published}, nil
}
func (p *Policy) active(ctx context.Context, did syntax.DID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p == nil || p.actor != did {
		return core.ErrDenied
	}
	phase, err := p.lifecycle.Status(ctx)
	if err != nil {
		return err
	}
	if phase != core.AccountActive {
		return core.ErrDenied
	}
	return ctx.Err()
}
func (p *Policy) AuthorizeRead(ctx context.Context, _ core.Principal, did syntax.DID) error {
	return p.active(ctx, did)
}
func (p *Policy) AuthorizeWrite(ctx context.Context, principal core.Principal, did syntax.DID) error {
	if principal.Subject != did || principal.Proof == "" {
		return core.ErrDenied
	}
	if err := p.active(ctx, did); err != nil {
		return err
	}
	if err := p.auth.AuthorizeReference(ctx, Reference(principal.Proof), NeedAnySession); err != nil {
		return err
	}
	return p.active(ctx, did)
}
func (p *Policy) AuthorizeOwner(ctx context.Context, principal core.Principal, did syntax.DID) error {
	return p.authorize(ctx, principal, did, NeedOwnerSession)
}
func (p *Policy) AuthorizePrivileged(ctx context.Context, principal core.Principal, did syntax.DID) error {
	return p.authorize(ctx, principal, did, NeedPrivilegedSession)
}
func (p *Policy) authorize(ctx context.Context, principal core.Principal, did syntax.DID, need Need) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p == nil || p.actor != did || principal.Subject != did || principal.Proof == "" {
		return core.ErrDenied
	}
	return p.auth.AuthorizeReference(ctx, Reference(principal.Proof), need)
}
func (p *Policy) AuthorizeBlobUpload(ctx context.Context, principal core.Principal, did syntax.DID, _ string) error {
	return p.AuthorizeWrite(ctx, principal, did)
}
func (p *Policy) AuthorizeBlobRead(ctx context.Context, did syntax.DID) error {
	return p.active(ctx, did)
}
func (p *Policy) AuthorizeBlobInventory(ctx context.Context, principal core.Principal, did syntax.DID, missing bool) error {
	if missing {
		return p.AuthorizeOwner(ctx, principal, did)
	}
	return p.active(ctx, did)
}
func (p *Policy) AuthorizePreferences(ctx context.Context, principal core.Principal, did syntax.DID) error {
	if err := p.active(ctx, did); err != nil {
		return err
	}
	return p.AuthorizeOwner(ctx, principal, did)
}
func (p *Policy) AuthorizeSubscribe(ctx context.Context, _ core.Principal) error {
	if p == nil {
		return core.ErrDenied
	}
	return p.active(ctx, p.actor)
}
func (p *Policy) VerifyPublishedIdentity(ctx context.Context, did syntax.DID) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p == nil || p.actor != did {
		return core.ErrDenied
	}
	return p.published(ctx, did)
}
