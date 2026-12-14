package oauth

import (
	"context"
	"errors"
	"strings"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/core"
)

// Policy verifies live grants at the domain operation, not merely at HTTP
// authentication. It never grants owner/account operations to OAuth clients.
type Policy struct{ Server *Server }

func (p Policy) AuthorizePrivate(ctx context.Context, principal core.Principal, actor syntax.DID) error {
	if p.Server == nil || p.Server.proof == nil || principal.Subject != actor || actor != p.Server.proof.config.Actor {
		return core.ErrDenied
	}
	grant, err := p.Server.ResolveGrant(ctx, principal.Proof)
	if errors.Is(err, ErrInvalidToken) {
		return core.ErrDenied
	}
	if err != nil {
		return err
	}
	if grant.Subject != actor || grant.Scope != "atproto transition:generic" {
		return core.ErrDenied
	}
	return ctx.Err()
}
func (p Policy) AuthorizeMutation(ctx context.Context, principal core.Principal, actor syntax.DID, writes []core.Write) error {
	if err := p.AuthorizePrivate(ctx, principal, actor); err != nil {
		return err
	}
	for _, w := range writes {
		collection, _, err := syntax.ParseRepoPath(w.Path)
		if err != nil {
			return core.ErrDenied
		}
		for _, prefix := range []string{"chat.", "com.atproto.server.", "com.atproto.identity.", "com.atproto.admin."} {
			if strings.HasPrefix(collection.String(), prefix) {
				return core.ErrDenied
			}
		}
	}
	return nil
}
