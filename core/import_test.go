package core

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
)

type importFixtureActor struct {
	*testActor
	imports        map[string]ImportReceipt
	lose           bool
	corruptReceipt bool
}

func (a *importFixtureActor) AcceptedImport(_ context.Context, id string) (ImportReceipt, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	r, ok := a.imports[id]
	if !ok {
		return ImportReceipt{}, ErrNotFound
	}
	return r.Clone(), nil
}
func (a *importFixtureActor) CommitImport(_ context.Context, p PreparedImport) (ImportReceipt, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.phase != AccountPrepared {
		return ImportReceipt{}, ErrDenied
	}
	if err := ValidateImportAcceptance(a.snapshot, p); err != nil {
		return ImportReceipt{}, err
	}
	next, intent, receipt := p.Snapshot(), p.Intent(), p.Receipt()
	if a.imports == nil {
		a.imports = map[string]ImportReceipt{}
	}
	if _, exists := a.imports[receipt.Token.ID]; exists {
		return ImportReceipt{}, ErrConflict
	}
	a.snapshot = next.clone()
	a.imports[receipt.Token.ID] = receipt.Clone()
	a.queued = append(a.queued, QueuedIntent{DID: next.DID, Sequence: int64(len(a.queued) + 1), OperationID: receipt.Token.ID, Intent: intent.Clone()})
	if a.lose {
		return ImportReceipt{}, errors.New("commit reply lost")
	}
	stored := receipt.Clone()
	if a.corruptReceipt {
		stored.Token.ID = ""
	}
	return stored, nil
}

func (a *importFixtureActor) ActivateImported(_ context.Context, p PreparedActivation) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if err := ValidateImportActivation(a.snapshot, a.phase, p); err != nil {
		return err
	}
	stored, found := a.imports[p.Receipt().Token.ID]
	if !found || !reflect.DeepEqual(stored, p.Receipt()) {
		return ErrConflict
	}
	if a.accountReceipts[p.OperationID()] == AccountActive && a.phase == AccountActive {
		return nil
	}
	if a.phase != AccountPrepared {
		return ErrDenied
	}
	if a.accountReceipts == nil {
		a.accountReceipts = map[string]AccountPhase{}
	}
	a.accountReceipts[p.OperationID()] = AccountActive
	a.phase = AccountActive
	a.queued = append(a.queued, QueuedIntent{DID: a.snapshot.DID, Sequence: int64(len(a.queued) + 1), OperationID: p.OperationID(), Account: &AccountIntent{Phase: AccountActive}})
	return nil
}

type trustedSource struct {
	signer testSigner
	allow  bool
	calls  int
}

func (s *trustedSource) SourceKey(ctx context.Context, _ Principal, _ syntax.DID, _ Head, _ []byte) (atcrypto.PublicKey, error) {
	s.calls++
	if !s.allow {
		return nil, ErrDenied
	}
	return s.signer.PublicKey(ctx)
}

type importGrant struct {
	allow bool
	calls int
}

func (g *importGrant) AuthorizeImport(context.Context, Principal, syntax.DID) error {
	g.calls++
	if !g.allow {
		return ErrDenied
	}
	return nil
}

func TestSourceAuthorizedImportBindsSelectedCARToPreparedActorReceipt(t *testing.T) {
	ctx := context.Background()
	source, _, _, sourceSigner := newSignedFixture(t)
	if _, err := source.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Apply(ctx, Mutation{ID: "source-post", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: postRecord("prior")}}}); err != nil {
		t.Fatal(err)
	}
	archive, err := source.Export(ctx)
	if err != nil {
		t.Fatal(err)
	}
	destKey, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	blocks, actor, signer := &testBlocks{}, &importFixtureActor{testActor: &testActor{}}, testSigner{key: destKey}
	dest, err := NewRepository("did:example:alice", blocks, actor, signer)
	if err != nil {
		t.Fatal(err)
	}
	first, err := dest.Initialize(ctx, "3jqfcqzm3fo2j")
	if err != nil {
		t.Fatal(err)
	}
	actor.mu.Lock()
	actor.phase = AccountPrepared
	actor.mu.Unlock()
	grant, trust := &importGrant{allow: true}, &trustedSource{signer: sourceSigner, allow: true}
	service, err := NewImportService(dest, grant, trust)
	if err != nil {
		t.Fatal(err)
	}
	principal := Principal{Subject: "did:example:alice", Proof: "owner"}
	input := ImportInput{ID: "source-transfer", ExpectedHead: first.Head.Commit, ContentLength: int64(len(archive)), CAR: bytes.NewReader(archive)}
	actor.lose = true
	if _, err = service.Import(ctx, principal, input); err == nil {
		t.Fatal("lost reply returned success")
	}
	actor.lose = false
	input.CAR = bytes.NewReader(archive)
	accepted, err := service.Import(ctx, principal, input)
	if err != nil || accepted.Validate() != nil || len(accepted.Snapshot.Records) != 1 || accepted.Snapshot.Head.Rev <= accepted.Source.Rev || !accepted.Snapshot.Head.Data.Equals(accepted.Source.Data) {
		t.Fatalf("import receipt/source: %+v %v", accepted, err)
	}
	if trust.calls < 3 || grant.calls < 3 {
		t.Fatalf("source and owner were not renewed: trust=%d owner=%d", trust.calls, grant.calls)
	}
	read, err := dest.GetRecord(ctx, "app.bsky.feed.post/3jqfcqzm3fo2k")
	if err != nil || read.CID != accepted.Snapshot.Records["app.bsky.feed.post/3jqfcqzm3fo2k"] {
		t.Fatalf("imported signed record missing: %+v %v", read, err)
	}
	if _, err = dest.Export(ctx); err != nil {
		t.Fatalf("signed imported selected CAR: %v", err)
	}
	encoder, err := NewEventEncoder(dest)
	if err != nil {
		t.Fatal(err)
	}
	actor.mu.Lock()
	importedEvent := actor.queued[len(actor.queued)-1]
	actor.mu.Unlock()
	if frame, err := encoder.Encode(ctx, importedEvent, time.Now()); err != nil || len(frame) == 0 {
		t.Fatalf("retained accepted import sync event not encodable: %v", err)
	}
	wrong := input
	wrong.ExpectedHead = accepted.Snapshot.Head.Commit
	wrong.CAR = bytes.NewReader(archive)
	if _, err = service.Import(ctx, principal, wrong); !errors.Is(err, ErrConflict) {
		t.Fatalf("same operation ID with changed expected head: %v", err)
	}
	grant.allow = false
	input.CAR = bytes.NewReader(archive)
	if _, err = service.Import(ctx, principal, input); !errors.Is(err, ErrDenied) {
		t.Fatalf("revoked owner recovered import: %v", err)
	}
	blocks.mu.Lock()
	beforeFailure := len(blocks.data)
	blocks.mu.Unlock()
	actor.mu.Lock()
	actor.phase = AccountActive
	actor.mu.Unlock()
	failed := ImportInput{ID: "failed-import", ExpectedHead: accepted.Snapshot.Head.Commit, ContentLength: int64(len(archive)), CAR: bytes.NewReader(archive)}
	if _, err = service.Import(ctx, principal, failed); err == nil {
		t.Fatal("import accepted outside prepared phase")
	}
	blocks.mu.Lock()
	afterFailure := len(blocks.data)
	blocks.mu.Unlock()
	if afterFailure != beforeFailure {
		t.Fatalf("failed import leaked %d staged blocks", afterFailure-beforeFailure)
	}
	actor.mu.Lock()
	actor.phase = AccountPrepared
	actor.mu.Unlock()

	identity := &lifecycleGrant{owner: true}
	activation, err := NewImportActivationService(dest, identity)
	if err != nil {
		t.Fatal(err)
	}
	if err = activation.Activate(ctx, principal, input.ID); !errors.Is(err, ErrDenied) {
		t.Fatalf("unpublished destination activated: %v", err)
	}
	identity.published = true
	if err = activation.Activate(ctx, principal, input.ID); err != nil {
		t.Fatal(err)
	}
	actor.mu.Lock()
	count := len(actor.queued)
	accountEvent := actor.queued[count-1]
	actor.mu.Unlock()
	if accountEvent.Account == nil || accountEvent.Account.Phase != AccountActive {
		t.Fatalf("activated account intent missing: %+v", accountEvent)
	}
	if frame, err := encoder.Encode(ctx, accountEvent, time.Now()); err != nil || len(frame) == 0 {
		t.Fatalf("accepted activation event not encodable: %v", err)
	}
	if err = activation.Activate(ctx, principal, input.ID); err != nil {
		t.Fatal(err)
	}
	actor.mu.Lock()
	defer actor.mu.Unlock()
	if len(actor.queued) != count {
		t.Fatal("idempotent activation enqueued duplicate account event")
	}
}

func TestImportAcceptanceValidationHonorsCancellation(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := ValidateImportAcceptanceContext(ctx, Snapshot{}, PreparedImport{}); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled import acceptance: %v", err)
	}
}

func TestAmbiguousImportFlushesOverlayWithoutDelete(t *testing.T) {
	ctx := context.Background()
	source, _, _, sourceSigner := newSignedFixture(t)
	if _, err := source.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Apply(ctx, Mutation{ID: "ambiguous-source", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: postRecord("prior")}}}); err != nil {
		t.Fatal(err)
	}
	archive, err := source.Export(ctx)
	if err != nil {
		t.Fatal(err)
	}
	destKey, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	_, raw, _, _ := newSignedFixture(t)
	blocks := plainBlocks{Blocks: raw}
	actor := &importFixtureActor{testActor: &testActor{}}
	dest, err := NewRepository("did:example:alice", blocks, actor, testSigner{key: destKey})
	if err != nil {
		t.Fatal(err)
	}
	first, err := dest.Initialize(ctx, "3jqfcqzm3fo2j")
	if err != nil {
		t.Fatal(err)
	}
	actor.mu.Lock()
	actor.phase = AccountPrepared
	actor.mu.Unlock()
	service, err := NewImportService(dest, &importGrant{allow: true}, &trustedSource{signer: sourceSigner, allow: true})
	if err != nil {
		t.Fatal(err)
	}
	actor.lose = true
	input := ImportInput{ID: "ambiguous-import", ExpectedHead: first.Head.Commit, ContentLength: int64(len(archive)), CAR: bytes.NewReader(archive)}
	if _, err = service.Import(ctx, Principal{Subject: "did:example:alice", Proof: "owner"}, input); err == nil {
		t.Fatal("lost import reply returned success")
	}
	if _, err = dest.GetRecord(ctx, "app.bsky.feed.post/3jqfcqzm3fo2k"); err != nil {
		t.Fatalf("accepted ambiguous import bytes lost: %v", err)
	}
	if _, err = dest.Export(ctx); err != nil {
		t.Fatalf("accepted ambiguous import export: %v", err)
	}
}

func TestInvalidImportReceiptRetainsAcceptedBlocks(t *testing.T) {
	ctx := context.Background()
	source, _, _, sourceSigner := newSignedFixture(t)
	if _, err := source.Initialize(ctx, "3jqfcqzm3fo2j"); err != nil {
		t.Fatal(err)
	}
	if _, err := source.Apply(ctx, Mutation{ID: "invalid-receipt-source", Rev: "3jqfcqzm3fo2k", Writes: []Write{{Action: CreateRecord, Path: "app.bsky.feed.post/3jqfcqzm3fo2k", Record: postRecord("source")}}}); err != nil {
		t.Fatal(err)
	}
	archive, err := source.Export(ctx)
	if err != nil {
		t.Fatal(err)
	}
	destKey, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	blocks := &testBlocks{}
	actor := &importFixtureActor{testActor: &testActor{}, corruptReceipt: true}
	dest, err := NewRepository("did:example:alice", blocks, actor, testSigner{key: destKey})
	if err != nil {
		t.Fatal(err)
	}
	first, err := dest.Initialize(ctx, "3jqfcqzm3fo2j")
	if err != nil {
		t.Fatal(err)
	}
	actor.mu.Lock()
	actor.phase = AccountPrepared
	actor.mu.Unlock()
	service, err := NewImportService(dest, &importGrant{allow: true}, &trustedSource{signer: sourceSigner, allow: true})
	if err != nil {
		t.Fatal(err)
	}
	blocks.mu.Lock()
	before := len(blocks.data)
	blocks.mu.Unlock()
	input := ImportInput{ID: "invalid-receipt", ExpectedHead: first.Head.Commit, ContentLength: int64(len(archive)), CAR: bytes.NewReader(archive)}
	if _, err = service.Import(ctx, Principal{Subject: "did:example:alice", Proof: "owner"}, input); !errors.Is(err, ErrInvalid) {
		t.Fatalf("invalid receipt result: %v", err)
	}
	blocks.mu.Lock()
	after := len(blocks.data)
	blocks.mu.Unlock()
	if after <= before {
		t.Fatalf("invalid receipt discarded accepted blocks: before=%d after=%d", before, after)
	}
	if _, err = dest.GetRecord(ctx, "app.bsky.feed.post/3jqfcqzm3fo2k"); err != nil {
		t.Fatalf("accepted import bytes missing after invalid receipt: %v", err)
	}
}
