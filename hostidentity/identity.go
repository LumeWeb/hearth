package hostidentity

import (
	"context"
	"errors"
	hearth "go.lumeweb.com/hearth/core"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/internal/identitycheck"
)

// A hosted identity is a claim to check against separately fetched current
// DID and handle evidence, never proof of publication by configuration alone.
type HostedIdentity struct {
	DID           syntax.DID
	Handle        syntax.Handle
	Endpoint      string
	RepoPublicKey string
}
type HandleDirectory interface {
	ResolveHandle(context.Context, syntax.Handle) (syntax.DID, error)
}

func VerifyHostedIdentity(ctx context.Context, claim HostedIdentity, document []byte, handles HandleDirectory) error {
	published, err := InspectHostedIdentity(ctx, claim, document, handles)
	if err != nil {
		return err
	}
	if !published {
		return hearth.ErrDenied
	}
	return nil
}

// InspectHostedIdentity distinguishes absent or mismatched published handle
// evidence (false) from a corrupt DID document or failed directory lookup.
func InspectHostedIdentity(ctx context.Context, claim HostedIdentity, document []byte, handles HandleDirectory) (bool, error) {
	published, err := identitycheck.Inspect(ctx, identitycheck.Claim(claim), document, handles)
	switch {
	case errors.Is(err, hearth.ErrNotFound):
		return false, nil
	case errors.Is(err, identitycheck.ErrInvalid):
		return false, hearth.ErrInvalid
	default:
		return published, err
	}
}
