package core

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
)

func TestMigrationAdmissionProofRequiresAcceptedKeyPublishedOwnerAndBoundedAudience(t *testing.T) {
	ctx := context.Background()
	key, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	did := syntax.DID("did:plc:ewvi7nxzyoun6zhxrhs64oiz")
	signer := testSigner{key: key}
	actor := &testActor{}
	repo, err := NewRepository(did, &testBlocks{}, actor, signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	observed, keyID, _, err := repo.VerifiedSigningKey(ctx)
	if err != nil || observed != did || keyID == "" {
		t.Fatalf("accepted signing key: %s %s %v", observed, keyID, err)
	}
	owner := &lifecycleGrant{owner: true, published: false}
	principal := Principal{Subject: did, Proof: "owner"}
	pub, err := signer.PublicKey(ctx)
	if err != nil || pub == nil || pub.DIDKey() != keyID {
		t.Fatalf("accepted signing key mismatch: %v", err)
	}
	auth, err := NewMigrationServiceAuth(repo, "did:web:destination.example.com", owner)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = auth.Issue(ctx, principal, "did:web:destination.example.com", "com.atproto.server.createAccount", 0); !errors.Is(err, ErrDenied) {
		t.Fatalf("unpublished identity issued admission proof: %v", err)
	}
	owner.published = true
	if _, err = auth.Issue(ctx, principal, "did:web:other.example.com", "com.atproto.server.createAccount", 0); !errors.Is(err, ErrDenied) {
		t.Fatalf("arbitrary audience issued proof: %v", err)
	}
	token, err := auth.Issue(ctx, principal, "did:web:destination.example.com", "com.atproto.server.createAccount", time.Now().Add(time.Minute).Unix())
	if err != nil {
		t.Fatal(err)
	}
	if _, err = VerifyServiceAuth(ctx, token, pub, did, "did:web:destination.example.com", "com.atproto.server.createAccount", time.Now()); err != nil {
		t.Fatal(err)
	}
	owner.owner = false
	if _, err = auth.Issue(ctx, principal, "did:web:destination.example.com", "com.atproto.server.createAccount", 0); !errors.Is(err, ErrDenied) {
		t.Fatalf("revoked owner issued admission proof: %v", err)
	}
}

type privilegedGrant struct {
	lifecycleGrant
	privileged bool
}

func (p *privilegedGrant) AuthorizePrivileged(context.Context, Principal, syntax.DID) error {
	p.checks++
	if !p.owner && !p.privileged {
		return ErrDenied
	}
	return nil
}

func TestMigrationAdmissionProofAcceptsPrivilegedSessionPolicy(t *testing.T) {
	ctx := context.Background()
	key, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	did := syntax.DID("did:plc:ewvi7nxzyoun6zhxrhs64oiz")
	repo, err := NewRepository(did, &testBlocks{}, &testActor{}, testSigner{key: key})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	grant := &privilegedGrant{lifecycleGrant: lifecycleGrant{owner: true, published: true}}
	auth, err := NewMigrationServiceAuth(repo, "did:web:destination.example.com", grant)
	if err != nil {
		t.Fatal(err)
	}
	principal := Principal{Subject: did, Proof: "live-session"}
	if _, err = auth.Issue(ctx, principal, "did:web:destination.example.com", "com.atproto.server.createAccount", 0); err != nil {
		t.Fatalf("owner session denied: %v", err)
	}
	grant.owner = false
	grant.privileged = true
	if _, err = auth.Issue(ctx, principal, "did:web:destination.example.com", "com.atproto.server.createAccount", 0); err != nil {
		t.Fatalf("privileged session denied: %v", err)
	}
	grant.privileged = false
	if _, err = auth.Issue(ctx, principal, "did:web:destination.example.com", "com.atproto.server.createAccount", 0); !errors.Is(err, ErrDenied) {
		t.Fatalf("unprivileged session issued admission proof: %v", err)
	}
}
