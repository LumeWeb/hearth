package migrationidentity

import (
	"context"
	"errors"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	hearth "go.lumeweb.com/hearth/core"
)

type recommendationSigner struct{ key atcrypto.PrivateKey }

func (s recommendationSigner) PublicKey(context.Context) (atcrypto.PublicKey, error) {
	return s.key.PublicKey()
}
func (s recommendationSigner) Sign(_ context.Context, data []byte) ([]byte, error) {
	return s.key.HashAndSign(data)
}

type recommendationOwner struct {
	allow bool
	calls int
}

func (o *recommendationOwner) AuthorizeOwner(_ context.Context, p hearth.Principal, did syntax.DID) error {
	o.calls++
	if !o.allow || p.Subject != did || p.Proof == "" {
		return hearth.ErrDenied
	}
	return nil
}

type rotationKeys []string

func (r rotationKeys) RecommendRotationKeys(context.Context, hearth.Principal, syntax.DID, string) ([]string, error) {
	return r, nil
}

func TestRecommendationsRequireCurrentOwnerAndConfiguredSigningKey(t *testing.T) {
	ctx := context.Background()
	key, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	rotation, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	rotPub, err := rotation.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	did := syntax.DID("did:plc:ewvi7nxzyoun6zhxrhs64oiz")
	owner := &recommendationOwner{allow: true}
	signer := recommendationSigner{key: key}
	if _, err = NewMigrationIdentityService(did, "alice.example.com", "http://127.0.0.1:9999", signer, owner, nil); !errors.Is(err, hearth.ErrInvalid) {
		t.Fatalf("insecure endpoint recommended: %v", err)
	}
	service, err := NewMigrationIdentityService(did, "alice.example.com", "https://pds.example.com", signer, owner, rotationKeys{rotPub.DIDKey()})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = service.Recommended(ctx, hearth.Principal{}); !errors.Is(err, hearth.ErrDenied) {
		t.Fatalf("anonymous recommendation: %v", err)
	}
	principal := hearth.Principal{Subject: did, Proof: "owner"}
	recommendation, err := service.Recommended(ctx, principal)
	if err != nil || len(recommendation.RotationKeys) != 1 || recommendation.RotationKeys[0] != rotPub.DIDKey() || recommendation.VerificationMethods["atproto"] != pub.DIDKey() || recommendation.Services["atproto_pds"].Endpoint != "https://pds.example.com" || owner.calls < 2 {
		t.Fatalf("wrong recommendation or insufficient owner renewal: %+v %v calls=%d", recommendation, err, owner.calls)
	}
	owner.allow = false
	if _, err = service.Recommended(ctx, principal); !errors.Is(err, hearth.ErrDenied) {
		t.Fatalf("revoked owner received recommendation: %v", err)
	}
}
