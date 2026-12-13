package hostidentity

import (
	"context"
	"encoding/json"
	"errors"
	hearth "go.lumeweb.com/hearth/core"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/identity"
	"github.com/bluesky-social/indigo/atproto/syntax"
)

type resolvedHandle struct {
	actor   syntax.DID
	failure error
	calls   int
}

func (h *resolvedHandle) ResolveHandle(_ context.Context, _ syntax.Handle) (syntax.DID, error) {
	h.calls++
	return h.actor, h.failure
}

func TestPublishedIdentityRequiresKeyServiceAliasAndForwardHandleEvidence(t *testing.T) {
	ctx := context.Background()
	private, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	key, err := private.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	claim := HostedIdentity{DID: "did:web:alice.example.com", Handle: "alice.example.com", Endpoint: "https://pds.example.com", RepoPublicKey: key.DIDKey()}
	doc := identity.DIDDocument{DID: claim.DID, AlsoKnownAs: []string{"at://" + claim.Handle.String()}, VerificationMethod: []identity.DocVerificationMethod{{ID: "#atproto", Controller: claim.DID.String(), Type: "Multikey", PublicKeyMultibase: key.Multibase()}}, Service: []identity.DocService{{ID: "#atproto_pds", Type: "AtprotoPersonalDataServer", ServiceEndpoint: claim.Endpoint}}}
	encode := func() []byte {
		raw, e := json.Marshal(doc)
		if e != nil {
			t.Fatal(e)
		}
		return raw
	}
	directory := &resolvedHandle{actor: claim.DID}
	if err = VerifyHostedIdentity(ctx, claim, encode(), directory); err != nil || directory.calls != 1 {
		t.Fatalf("valid published identity rejected: %v calls=%d", err, directory.calls)
	}
	if ok, e := InspectHostedIdentity(ctx, claim, encode(), &resolvedHandle{actor: "did:web:other.example.com"}); e != nil || ok {
		t.Fatalf("wrong forward handle treated as published: %v %v", ok, e)
	}
	if err = VerifyHostedIdentity(ctx, claim, encode(), &resolvedHandle{actor: "did:web:other.example.com"}); !errors.Is(err, hearth.ErrDenied) {
		t.Fatalf("handle mismatch passed: %v", err)
	}
	failure := errors.New("independent handle source unavailable")
	directory.failure = failure
	if _, err = InspectHostedIdentity(ctx, claim, encode(), directory); err != failure {
		t.Fatalf("directory failure hidden: %v", err)
	}
	for _, absent := range []error{hearth.ErrNotFound, identity.ErrHandleNotFound} {
		directory.failure = absent
		if found, err := InspectHostedIdentity(ctx, claim, encode(), directory); err != nil || found {
			t.Fatalf("absent handle treated as published: %v %v", found, err)
		}
	}
	directory.failure = nil
	if err = VerifyHostedIdentity(ctx, claim, encode(), directory); err != nil {
		t.Fatalf("recovered directory not retried: %v", err)
	}
	duplicate := append([]byte(`{"id":"did:web:other.example.com",`), encode()[1:]...)
	if err = VerifyHostedIdentity(ctx, claim, duplicate, directory); !errors.Is(err, hearth.ErrInvalid) {
		t.Fatalf("duplicate DID field accepted: %v", err)
	}
	doc.Service[0].ServiceEndpoint = "https://other.example.com"
	if err = VerifyHostedIdentity(ctx, claim, encode(), directory); !errors.Is(err, hearth.ErrInvalid) {
		t.Fatalf("wrong PDS service endpoint accepted: %v", err)
	}
	doc.Service[0].ServiceEndpoint = claim.Endpoint
	doc.AlsoKnownAs = nil
	if err = VerifyHostedIdentity(ctx, claim, encode(), directory); !errors.Is(err, hearth.ErrDenied) {
		t.Fatalf("missing publication alias accepted: %v", err)
	}
	doc.AlsoKnownAs = []string{"at://" + claim.Handle.String()}
	doc.VerificationMethod = append(doc.VerificationMethod, doc.VerificationMethod[0])
	if err = VerifyHostedIdentity(ctx, claim, encode(), directory); !errors.Is(err, hearth.ErrInvalid) {
		t.Fatalf("duplicate signing method accepted: %v", err)
	}
}

func TestConfiguredIdentityCannotSubstitutePrivateOrTestEndpointForPublication(t *testing.T) {
	ctx := context.Background()
	private, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	key, err := private.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	claim := HostedIdentity{DID: "did:web:alice.example.com", Handle: "alice.example.com", Endpoint: "https://pds.example.com", RepoPublicKey: key.DIDKey()}
	doc := identity.DIDDocument{DID: claim.DID, AlsoKnownAs: []string{"at://" + claim.Handle.String()}, VerificationMethod: []identity.DocVerificationMethod{{ID: "#atproto", Controller: claim.DID.String(), Type: "Multikey", PublicKeyMultibase: key.Multibase()}}, Service: []identity.DocService{{ID: "#atproto_pds", Type: "AtprotoPersonalDataServer", ServiceEndpoint: claim.Endpoint}}}
	raw, err := json.Marshal(doc)
	if err != nil {
		t.Fatal(err)
	}
	for _, endpoint := range []string{"http://pds.example.com", "https://127.0.0.1", "https://localhost", "https://fixture.test", "https://alice:placeholder@pds.example.com"} {
		bad := claim
		bad.Endpoint = endpoint
		if err = VerifyHostedIdentity(ctx, bad, raw, &resolvedHandle{actor: claim.DID}); !errors.Is(err, hearth.ErrInvalid) {
			t.Fatalf("unsafe endpoint %q accepted: %v", endpoint, err)
		}
	}
}
