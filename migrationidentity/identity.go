package migrationidentity

import (
	"context"
	"net/url"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	hearth "go.lumeweb.com/hearth/core"
)

// Recommendations describe configured destination identity; they are not
// evidence of published DID control or submitted PLC operations.
type MigrationRotationRecommender interface {
	RecommendRotationKeys(context.Context, hearth.Principal, syntax.DID, string) ([]string, error)
}
type RecommendedDIDService struct {
	Type     string `json:"type"`
	Endpoint string `json:"endpoint"`
}
type RecommendedDIDCredentials struct {
	RotationKeys        []string                         `json:"rotationKeys,omitempty"`
	AlsoKnownAs         []string                         `json:"alsoKnownAs"`
	VerificationMethods map[string]string                `json:"verificationMethods"`
	Services            map[string]RecommendedDIDService `json:"services"`
}
type MigrationIdentityService struct {
	did      syntax.DID
	handle   syntax.Handle
	endpoint string
	signer   hearth.Signer
	rotation MigrationRotationRecommender
	owner    interface {
		AuthorizeOwner(context.Context, hearth.Principal, syntax.DID) error
	}
}

func NewMigrationIdentityService(did syntax.DID, handle syntax.Handle, endpoint string, signer hearth.Signer, owner interface {
	AuthorizeOwner(context.Context, hearth.Principal, syntax.DID) error
}, rotation MigrationRotationRecommender) (*MigrationIdentityService, error) {
	if _, err := syntax.ParseDID(did.String()); err != nil || signer == nil || owner == nil || endpoint == "" {
		return nil, hearth.ErrInvalid
	}
	parsedHandle, err := syntax.ParseHandle(handle.String())
	if err != nil || parsedHandle.Normalize() != handle {
		return nil, hearth.ErrInvalid
	}
	address, err := url.Parse(endpoint)
	if err != nil || address.Scheme != "https" || address.Hostname() == "" || address.User != nil || address.Path != "" || address.RawQuery != "" || address.Fragment != "" || address.Opaque != "" || address.String() != endpoint {
		return nil, hearth.ErrInvalid
	}
	if _, err = syntax.ParseHandle(address.Hostname()); err != nil {
		return nil, hearth.ErrInvalid
	}
	return &MigrationIdentityService{did: did, handle: handle, endpoint: endpoint, signer: signer, owner: owner, rotation: rotation}, nil
}
func (s *MigrationIdentityService) ReserveSigningKey(ctx context.Context, did syntax.DID) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if s == nil || s.signer == nil {
		return "", hearth.ErrInvalid
	}
	if did != "" && did != s.did {
		return "", hearth.ErrDenied
	}
	pub, err := s.signer.PublicKey(ctx)
	if err != nil {
		return "", err
	}
	if pub == nil {
		return "", hearth.ErrInvalid
	}
	return pub.DIDKey(), ctx.Err()
}
func (s *MigrationIdentityService) Recommended(ctx context.Context, p hearth.Principal) (RecommendedDIDCredentials, error) {
	if s == nil || s.signer == nil || s.owner == nil {
		return RecommendedDIDCredentials{}, hearth.ErrInvalid
	}
	if p.Subject != s.did || p.Proof == "" {
		return RecommendedDIDCredentials{}, hearth.ErrDenied
	}
	if err := s.owner.AuthorizeOwner(ctx, p, s.did); err != nil {
		return RecommendedDIDCredentials{}, err
	}
	key, err := s.ReserveSigningKey(ctx, s.did)
	if err != nil {
		return RecommendedDIDCredentials{}, err
	}
	var rotations []string
	if s.rotation != nil {
		rotations, err = s.rotation.RecommendRotationKeys(ctx, p, s.did, key)
		if err != nil {
			return RecommendedDIDCredentials{}, err
		}
		if len(rotations) < 1 || len(rotations) > 5 {
			return RecommendedDIDCredentials{}, hearth.ErrInvalid
		}
		seen := map[string]bool{}
		for _, value := range rotations {
			if seen[value] {
				return RecommendedDIDCredentials{}, hearth.ErrInvalid
			}
			seen[value] = true
			parsed, err := atcrypto.ParsePublicDIDKey(value)
			if err != nil || parsed.DIDKey() != value {
				return RecommendedDIDCredentials{}, hearth.ErrInvalid
			}
		}
	}
	if err = s.owner.AuthorizeOwner(ctx, p, s.did); err != nil {
		return RecommendedDIDCredentials{}, err
	}
	return RecommendedDIDCredentials{RotationKeys: append([]string(nil), rotations...), AlsoKnownAs: []string{"at://" + s.handle.String()}, VerificationMethods: map[string]string{"atproto": key}, Services: map[string]RecommendedDIDService{"atproto_pds": {Type: "AtprotoPersonalDataServer", Endpoint: s.endpoint}}}, ctx.Err()
}
