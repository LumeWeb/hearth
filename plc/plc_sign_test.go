package plc

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	hearth "go.lumeweb.com/hearth/core"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
)

type rotationSigner struct {
	key   atcrypto.PrivateKey
	signs int
}

func (r *rotationSigner) PLCPublicKey(ctx context.Context) (string, error) {
	pub, err := r.key.PublicKey()
	if err != nil {
		return "", err
	}
	return pub.DIDKey(), ctx.Err()
}
func (r *rotationSigner) SignPLCBytes(_ context.Context, raw []byte) ([]byte, error) {
	r.signs++
	return r.key.HashAndSign(raw)
}

type plcDirectoryFixture struct {
	did syntax.DID
	raw []byte
	id  cid.Cid
}

func (d *plcDirectoryFixture) CurrentPLC(context.Context, syntax.DID) (PLCCurrent, error) {
	return PLCCurrent{DID: d.did, CID: d.id, Operation: bytes.Clone(d.raw)}, nil
}

type operatorApproval struct {
	token     string
	presented PLCCandidate
	consumed  int
}

func (o *operatorApproval) RequestPLCConfirmation(context.Context, hearth.Principal, hearth.Snapshot) error {
	return nil
}
func (o *operatorApproval) ConsumePLCConfirmation(_ context.Context, _ hearth.Principal, _ hearth.Snapshot, token string, c PLCCandidate) error {
	if token != o.token {
		return hearth.ErrDenied
	}
	o.presented = c
	o.consumed++
	return nil
}
func signedPLCTestOperation(t *testing.T, key atcrypto.PrivateKey, op plcOperation) ([]byte, cid.Cid) {
	t.Helper()
	unsigned, err := op.cbor(false)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := key.HashAndSign(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	op.Sig = base64.RawURLEncoding.EncodeToString(signature)
	raw, err := json.Marshal(op.wire(true))
	if err != nil {
		t.Fatal(err)
	}
	id, err := PLCOperationCID(raw)
	if err != nil {
		t.Fatal(err)
	}
	return raw, id
}

func TestPLCSigningConsumesExactOperatorCandidateAndRetainedRotationKey(t *testing.T) {
	ctx := context.Background()
	did := syntax.DID("did:plc:ewvi7nxzyoun6zhxrhs64oiz")
	repoKey, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	actor := &testActor{}
	repo, err := hearth.NewRepository(did, &testBlocks{}, actor, testSigner{key: repoKey})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = repo.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	key, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	rotation := &rotationSigner{key: key}
	rotationID, err := rotation.PLCPublicKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	repoPub, err := repoKey.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	old := plcOperation{RotationKeys: []string{rotationID}, AlsoKnownAs: []string{"at://alice.example.com"}, VerificationMethods: map[string]string{"atproto": repoPub.DIDKey()}, Services: map[string]plcEndpoint{"atproto_pds": {Type: "AtprotoPersonalDataServer", Endpoint: "https://old-pds.example.com"}}}
	oldRaw, oldID := signedPLCTestOperation(t, key, old)
	directory := &plcDirectoryFixture{did: did, raw: oldRaw, id: oldID}
	owner := &lifecycleGrant{owner: true, published: true}
	confirm := &operatorApproval{token: "fixture-operator-challenge"}
	service, err := NewPLCService(did, actor, directory, rotation, owner, confirm)
	if err != nil {
		t.Fatal(err)
	}
	principal := hearth.Principal{Subject: did, Proof: "live-owner"}
	if err = service.RequestPLCSignature(ctx, principal); err != nil {
		t.Fatal(err)
	}
	if _, err = service.SignPLC(ctx, principal, json.RawMessage(`{"token":"wrong-token"}`)); !errors.Is(err, hearth.ErrDenied) || rotation.signs != 0 {
		t.Fatalf("unconfirmed PLC operation signed: %v %d", err, rotation.signs)
	}
	signed, err := service.SignPLC(ctx, principal, json.RawMessage(`{"token":"fixture-operator-challenge"}`))
	if err != nil {
		t.Fatal(err)
	}
	if confirm.consumed != 1 || confirm.presented.DID() != did || !confirm.presented.Prev().Equals(oldID) || len(confirm.presented.SigningBytes()) == 0 {
		t.Fatalf("operator did not approve exact candidate: %+v", confirm.presented)
	}
	operation, err := parsePLCOperation(signed)
	if err != nil || operation.Prev != oldID.String() {
		t.Fatalf("signed predecessor mismatch: %+v %v", operation, err)
	}
	unsigned, err := operation.cbor(false)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := base64.RawURLEncoding.DecodeString(operation.Sig)
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey()
	if err != nil || public.HashAndVerify(unsigned, decoded) != nil {
		t.Fatalf("independent rotation key did not sign candidate: %v", err)
	}
	owner.owner = false
	if _, err = service.SignPLC(ctx, principal, json.RawMessage(`{"token":"fixture-operator-challenge"}`)); !errors.Is(err, hearth.ErrDenied) {
		t.Fatalf("revoked owner signed PLC: %v", err)
	}
}
