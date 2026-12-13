package core

import (
	"context"
	"crypto/sha256"
	"errors"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
)

func TestServiceAuthRequiresSelectedSigningKeyExactAdmissionAudienceAndMethod(t *testing.T) {
	ctx := context.Background()
	key, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	signer := testSigner{key: key}
	pub, err := signer.PublicKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	source := syntax.DID("did:plc:ewvi7nxzyoun6zhxrhs64oiz")
	dest := syntax.DID("did:web:destination.example.com")
	method := syntax.NSID("com.atproto.server.createAccount")
	raw, err := SignServiceAuth(ctx, signer, source, dest, method, time.Minute)
	if err != nil || raw == "" {
		t.Fatalf("sign admission proof: %v", err)
	}
	evidence, err := VerifyServiceAuth(ctx, raw, pub, source, dest, method, time.Now())
	if err != nil || len(evidence.ID) < 16 || evidence.Hash != sha256.Sum256([]byte(raw)) {
		t.Fatalf("selected-key verification: %+v %v", evidence, err)
	}
	if _, err = VerifyServiceAuth(ctx, raw, pub, source, "did:web:other.example.com", method, time.Now()); !errors.Is(err, ErrDenied) {
		t.Fatalf("wrong audience: %v", err)
	}
	if _, err = VerifyServiceAuth(ctx, raw, pub, source, dest, "com.atproto.repo.createRecord", time.Now()); !errors.Is(err, ErrDenied) {
		t.Fatalf("wrong lexicon: %v", err)
	}
	different, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	other, err := different.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	if _, err = VerifyServiceAuth(ctx, raw, other, source, dest, method, time.Now()); !errors.Is(err, ErrDenied) {
		t.Fatalf("untrusted key: %v", err)
	}
	if _, err = VerifyServiceAuth(ctx, raw, pub, source, dest, method, time.Now().Add(2*time.Hour)); !errors.Is(err, ErrDenied) {
		t.Fatalf("expired admission proof: %v", err)
	}
	if _, err = SignServiceAuth(ctx, signer, source, dest, method, 2*time.Hour); !errors.Is(err, ErrInvalid) {
		t.Fatalf("long-lived service proof: %v", err)
	}
	if ValidServiceAudience("did:web:destination.example.com#foo") != true || ValidServiceAudience("did:web:destination.example.com##foo") {
		t.Fatal("unsafe service-audience parser")
	}
}
