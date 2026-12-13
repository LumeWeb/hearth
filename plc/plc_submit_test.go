package plc

import (
	"bytes"
	"context"
	"errors"
	hearth "go.lumeweb.com/hearth/core"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
)

type plcHistory struct {
	current  PLCCurrent
	previous PLCCurrent
	reads    int
}

func (h *plcHistory) CurrentPLC(context.Context, syntax.DID) (PLCCurrent, error) {
	h.reads++
	return PLCCurrent{DID: h.current.DID, CID: h.current.CID, Operation: bytes.Clone(h.current.Operation)}, nil
}
func (h *plcHistory) PreviousPLC(_ context.Context, _ syntax.DID, id cid.Cid) (PLCCurrent, error) {
	if !id.Equals(h.previous.CID) {
		return PLCCurrent{}, hearth.ErrNotFound
	}
	return h.previous, nil
}

type plcPublisherFixture struct {
	history *plcHistory
	calls   int
	apply   bool
}

func (p *plcPublisherFixture) PublishPLC(_ context.Context, event PLCPublication) error {
	p.calls++
	if p.apply {
		p.history.current = PLCCurrent{DID: event.DID(), CID: event.CID(), Operation: event.Operation()}
	}
	return errors.New("external publish reply lost")
}

type preparedPLCGrant struct {
	expected hearth.Head
	allow    bool
	checks   int
}

func (p *preparedPLCGrant) AuthorizePreparedSubmission(_ context.Context, _ syntax.DID, head hearth.Head) error {
	p.checks++
	if !p.allow || head != p.expected {
		return hearth.ErrDenied
	}
	return nil
}

func TestPLCSubmissionReconcilesLostReplyAndRequiresPreparedImportGuard(t *testing.T) {
	ctx := context.Background()
	did := syntax.DID("did:plc:ewvi7nxzyoun6zhxrhs64oiz")
	signingKey, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	signer := testSigner{key: signingKey}
	repoPub, err := signer.PublicKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	actor := &testActor{}
	repo, err := hearth.NewRepository(did, &testBlocks{}, actor, signer)
	if err != nil {
		t.Fatal(err)
	}
	accepted, err := repo.Initialize(ctx, "3jqfcqzm3fo2j")
	if err != nil {
		t.Fatal(err)
	}
	rotation, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	rotationPub, err := rotation.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	old := plcOperation{RotationKeys: []string{rotationPub.DIDKey()}, AlsoKnownAs: []string{"at://alice.example.com"}, VerificationMethods: map[string]string{"atproto": repoPub.DIDKey()}, Services: map[string]plcEndpoint{"atproto_pds": {Type: "AtprotoPersonalDataServer", Endpoint: "https://prior.example.com"}}}
	oldRaw, oldID := signedPLCTestOperation(t, rotation, old)
	proposed := old
	proposed.Prev = oldID.String()
	proposed.Services = map[string]plcEndpoint{"atproto_pds": {Type: "AtprotoPersonalDataServer", Endpoint: "https://pds.example.com"}}
	signed, nextID := signedPLCTestOperation(t, rotation, proposed)
	history := &plcHistory{current: PLCCurrent{DID: did, CID: oldID, Operation: oldRaw}, previous: PLCCurrent{DID: did, CID: oldID, Operation: oldRaw}}
	publisher := &plcPublisherFixture{history: history, apply: true}
	owner := &lifecycleGrant{owner: true, published: true}
	principal := hearth.Principal{Subject: did, Proof: "session"}
	target := PLCSubmitTarget{DID: did, Handle: "alice.example.com", Endpoint: "https://pds.example.com", RotationKeys: []string{rotationPub.DIDKey()}}
	submit, err := NewPLCSubmitService(target, actor, repo, history, publisher, owner)
	if err != nil {
		t.Fatal(err)
	}
	observed, err := submit.SubmitPLC(ctx, principal, signed)
	if err != nil || !observed.CID.Equals(nextID) || publisher.calls != 1 {
		t.Fatalf("lost external reply not reconciled: %+v %v publishes=%d", observed, err, publisher.calls)
	}
	if _, err = submit.SubmitPLC(ctx, principal, signed); err != nil || publisher.calls != 1 {
		t.Fatalf("retry duplicated PLC publication: %v %d", err, publisher.calls)
	}
	wrong := proposed
	wrong.Services = map[string]plcEndpoint{"atproto_pds": {Type: "AtprotoPersonalDataServer", Endpoint: "https://other.example.com"}}
	bad, _ := signedPLCTestOperation(t, rotation, wrong)
	if _, err = submit.SubmitPLC(ctx, principal, bad); !errors.Is(err, hearth.ErrDenied) {
		t.Fatalf("wrong hosted endpoint published: %v", err)
	}
	actor.mu.Lock()
	actor.phase = hearth.AccountPrepared
	actor.mu.Unlock()
	if _, err = submit.SubmitPLC(ctx, principal, signed); err == nil {
		t.Fatal("ordinary submit allowed prepared actor")
	}
	guard := &preparedPLCGrant{expected: accepted.Head, allow: false}
	prepared, err := NewPreparedPLCSubmitService(target, actor, repo, history, publisher, owner, guard)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = prepared.SubmitPLC(ctx, principal, signed); !errors.Is(err, hearth.ErrDenied) {
		t.Fatalf("unaccepted prepared source submitted: %v", err)
	}
	guard.allow = true
	if _, err = prepared.SubmitPLC(ctx, principal, signed); err != nil || guard.checks < 2 {
		t.Fatalf("accepted prepared source could not observe existing PLC: %v checks=%d", err, guard.checks)
	}
	if _, err = NewPLCSubmitService(PLCSubmitTarget{DID: did, Handle: "alice.example.com", Endpoint: "http://pds.example.com", RotationKeys: target.RotationKeys}, actor, repo, history, publisher, owner); !errors.Is(err, hearth.ErrInvalid) {
		t.Fatalf("insecure PLC destination: %v", err)
	}
}
