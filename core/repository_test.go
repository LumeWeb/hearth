package core

import (
	"bytes"
	"context"
	"errors"
	"reflect"
	"strconv"
	"sync"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	indigorepo "github.com/bluesky-social/indigo/atproto/repo"
	"github.com/ipfs/go-cid"
)

type testBlocks struct {
	mu     sync.Mutex
	data   map[string][]byte
	refuse bool
	puts   int
}

func (b *testBlocks) Put(_ context.Context, id cid.Cid, data []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.puts++
	if b.refuse {
		return errors.New("immutable bytes unavailable")
	}
	actual, err := id.Prefix().Sum(data)
	if err != nil || !actual.Equals(id) {
		return ErrInvalid
	}
	if b.data == nil {
		b.data = map[string][]byte{}
	}
	b.data[id.String()] = bytes.Clone(data)
	return nil
}
func (b *testBlocks) Has(_ context.Context, id cid.Cid) (bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	_, ok := b.data[id.String()]
	return ok, nil
}

func (b *testBlocks) Delete(_ context.Context, id cid.Cid) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.data, id.String())
	return nil
}

func (b *testBlocks) Get(_ context.Context, id cid.Cid) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	data, ok := b.data[id.String()]
	if !ok {
		return nil, ErrNotFound
	}
	return bytes.Clone(data), nil
}

type testActor struct {
	mu              sync.Mutex
	snapshot        Snapshot
	present         bool
	phase           AccountPhase
	intents         []Intent
	receipts        map[string]Receipt
	accountReceipts map[string]AccountPhase
	queued          []QueuedIntent
	acks            map[int64]string
	lostReply       bool
}

func (a *testActor) CurrentHead(_ context.Context) (Snapshot, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.present {
		return Snapshot{}, ErrNotFound
	}
	return Snapshot{DID: a.snapshot.DID, Head: a.snapshot.Head}, nil
}

func (a *testActor) RecordCount(_ context.Context) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.present {
		return 0, ErrNotFound
	}
	return len(a.snapshot.Records), nil
}

func (a *testActor) Current(_ context.Context) (Snapshot, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.present {
		return Snapshot{}, ErrNotFound
	}
	return a.snapshot.clone(), nil
}
func (a *testActor) Accepted(_ context.Context, id string) (Receipt, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	r, ok := a.receipts[id]
	if !ok {
		return Receipt{}, ErrNotFound
	}
	r.Snapshot = r.Snapshot.clone()
	return r, nil
}
func (a *testActor) AcceptDelta(_ context.Context, expected cid.Cid, next Snapshot, intent Intent, token RequestToken) error {
	return a.Accept(context.Background(), expected, next, intent, token)
}

func (a *testActor) Accept(_ context.Context, expected cid.Cid, next Snapshot, intent Intent, token RequestToken) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.receipts[token.ID]; ok {
		return ErrConflict
	}
	if _, ok := a.accountReceipts[token.ID]; ok {
		return ErrConflict
	}
	if a.present && a.phase != AccountActive {
		return ErrDenied
	}
	var old *Snapshot
	if a.present {
		old = &a.snapshot
	}
	if err := ValidateAcceptanceDelta(old, expected, next, intent); err != nil {
		return err
	}
	if a.receipts == nil {
		a.receipts = map[string]Receipt{}
	}
	if !a.present {
		a.phase = AccountActive
	}
	a.present = true
	if next.Delta {
		for _, change := range intent.Operations {
			if change.After.Defined() {
				a.snapshot.Records[change.Path] = change.After
			} else {
				delete(a.snapshot.Records, change.Path)
			}
		}
		a.snapshot.Head = next.Head
		a.snapshot.Delta = false
	} else {
		a.snapshot = next.clone()
	}
	a.intents = append(a.intents, intent.Clone())
	a.receipts[token.ID] = Receipt{Token: token, Snapshot: next.clone()}
	a.queued = append(a.queued, QueuedIntent{DID: next.DID, Sequence: int64(len(a.queued) + 1), OperationID: token.ID, Intent: intent.Clone()})
	if a.lostReply {
		return errors.New("accepted but reply lost")
	}
	return nil
}

func (a *testActor) Status(_ context.Context) (AccountPhase, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.present {
		return "", ErrNotFound
	}
	return a.phase, nil
}
func (a *testActor) Transition(_ context.Context, from, to AccountPhase) error {
	if (from != AccountActive && from != AccountDeactivated) || (to != AccountActive && to != AccountDeactivated) || from == to {
		return ErrInvalid
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.present {
		return ErrNotFound
	}
	if a.phase != from {
		return ErrConflict
	}
	a.phase = to
	sequence := int64(len(a.queued) + 1)
	operation := "acct:" + strconv.FormatInt(sequence, 10)
	if a.accountReceipts == nil {
		a.accountReceipts = map[string]AccountPhase{}
	}
	a.accountReceipts[operation] = to
	a.queued = append(a.queued, QueuedIntent{DID: a.snapshot.DID, Sequence: sequence, OperationID: operation, Account: &AccountIntent{Phase: to}})
	return nil
}
func (a *testActor) AcceptedAccount(_ context.Context, id string) (AccountPhase, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	phase, found := a.accountReceipts[id]
	if !found {
		return "", ErrNotFound
	}
	return phase, nil
}
func (a *testActor) Next(_ context.Context) (QueuedIntent, bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, event := range a.queued {
		if a.acks[event.Sequence] == "" {
			event.Intent = event.Intent.Clone()
			if event.Account != nil {
				copy := *event.Account
				event.Account = &copy
			}
			return event, true, nil
		}
	}
	return QueuedIntent{}, false, nil
}
func (a *testActor) Acknowledge(_ context.Context, event QueuedIntent, receipt string) error {
	if receipt == "" || len(receipt) > 256 || !event.ValidKind() {
		return ErrInvalid
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if event.Sequence < 1 || event.Sequence > int64(len(a.queued)) || !reflect.DeepEqual(event, a.queued[event.Sequence-1]) {
		return ErrConflict
	}
	if previous := a.acks[event.Sequence]; previous != "" {
		if previous != receipt {
			return ErrConflict
		}
		return nil
	}
	for _, earlier := range a.queued[:event.Sequence-1] {
		if a.acks[earlier.Sequence] == "" {
			return ErrConflict
		}
	}
	if a.acks == nil {
		a.acks = map[int64]string{}
	}
	a.acks[event.Sequence] = receipt
	return nil
}

type testSigner struct{ key atcrypto.PrivateKey }

func (s testSigner) PublicKey(context.Context) (atcrypto.PublicKey, error) { return s.key.PublicKey() }
func (s testSigner) Sign(_ context.Context, raw []byte) ([]byte, error) {
	return s.key.HashAndSign(raw)
}
func newSignedFixture(t *testing.T) (*Repository, *testBlocks, *testActor, testSigner) {
	t.Helper()
	key, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	blocks, actor, signer := &testBlocks{}, &testActor{}, testSigner{key: key}
	r, err := NewRepository("did:example:alice", blocks, actor, signer)
	if err != nil {
		t.Fatal(err)
	}
	return r, blocks, actor, signer
}

func TestSignedGenesisHasVerifiableSelectedCARAfterReopeningHandle(t *testing.T) {
	ctx := context.Background()
	r, blocks, actor, signer := newSignedFixture(t)
	initial, err := r.Initialize(ctx, "3jqfcqzm3fo2j")
	if err != nil {
		t.Fatal(err)
	}
	if !initial.Head.Commit.Defined() || !initial.Head.Data.Defined() || len(actor.intents) != 1 || actor.intents[0].Commit != initial.Head.Commit {
		t.Fatalf("genesis head and accepted event diverged: %+v", initial)
	}
	reopened, err := NewRepository("did:example:alice", blocks, actor, signer)
	if err != nil {
		t.Fatal(err)
	}
	archive, err := reopened.Export(ctx)
	if err != nil {
		t.Fatal(err)
	}
	commit, selected, err := indigorepo.LoadRepoFromCAR(ctx, bytes.NewReader(archive))
	if err != nil {
		t.Fatal(err)
	}
	pub, err := signer.PublicKey(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err = commit.VerifySignature(pub); err != nil {
		t.Fatal(err)
	}
	if commit.DID != "did:example:alice" || !commit.Data.Equals(initial.Head.Data) || !selected.MST.IsEmpty() {
		t.Fatalf("invalid selected signed genesis %+v", commit)
	}
}

func TestGenesisRetryAfterLostReplyKeepsOriginalSignedSnapshot(t *testing.T) {
	ctx := context.Background()
	r, _, actor, _ := newSignedFixture(t)
	actor.lostReply = true
	if _, err := r.Initialize(ctx, "3jqfcqzm3fo2j"); err == nil {
		t.Fatal("simulated lost reply was not observed")
	}
	accepted, err := actor.Current(ctx)
	if err != nil {
		t.Fatal(err)
	}
	actor.lostReply = false
	retried, err := r.Initialize(ctx, "3jqfcqzm3fo2j")
	if err != nil || retried.Head != accepted.Head || len(actor.intents) != 1 {
		t.Fatalf("retry diverged or committed twice: snapshot=%+v err=%v intents=%d", retried, err, len(actor.intents))
	}
	if _, err = r.Initialize(ctx, "3jqfcqzm3fo2k"); !errors.Is(err, ErrConflict) {
		t.Fatalf("second genesis accepted: %v", err)
	}
}

type cancelingBlocks struct {
	*testBlocks
	cancel context.CancelFunc
}

func (b cancelingBlocks) Put(ctx context.Context, id cid.Cid, data []byte) error {
	if err := b.testBlocks.Put(ctx, id, data); err != nil {
		return err
	}
	b.cancel()
	return nil
}

func TestGenesisCancelledAfterStagingLeavesNoAcceptedHead(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	_, blocks, actor, signer := newSignedFixture(t)
	r, err := NewRepository("did:example:alice", cancelingBlocks{blocks, cancel}, actor, signer)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = r.Initialize(ctx, "3jqfcqzm3fo2j"); !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled genesis result: %v", err)
	}
	if _, err = actor.Current(context.Background()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("canceled genesis accepted head: %v", err)
	}
}

func TestSelectedCARRejectsCorruptedContentBeforeExposure(t *testing.T) {
	ctx := context.Background()
	r, blocks, _, _ := newSignedFixture(t)
	selected, err := r.Initialize(ctx, "3jqfcqzm3fo2j")
	if err != nil {
		t.Fatal(err)
	}
	blocks.mu.Lock()
	blocks.data[selected.Head.Commit.String()] = []byte("wrong signed content")
	blocks.mu.Unlock()
	if _, err = r.Export(ctx); !errors.Is(err, ErrInvalid) {
		t.Fatalf("corrupted commit exported: %v", err)
	}
}

func TestGenesisDoesNotAcceptHeadWhenContentCannotBeStored(t *testing.T) {
	ctx := context.Background()
	r, blocks, actor, _ := newSignedFixture(t)
	blocks.refuse = true
	if _, err := r.Initialize(ctx, "3jqfcqzm3fo2j"); err == nil {
		t.Fatal("genesis accepted without durable content")
	}
	if _, err := actor.Current(ctx); !errors.Is(err, ErrNotFound) {
		t.Fatalf("actor advanced after failed block: %v", err)
	}
	if len(actor.intents) != 0 {
		t.Fatalf("event accepted after failed block: %d", len(actor.intents))
	}
}

func TestRepositoriesSharingBlocksShareMutationLock(t *testing.T) {
	blocks := &testBlocks{}
	first, err := NewRepository("did:example:alice", blocks, &testActor{}, testSigner{})
	if err != nil {
		t.Fatal(err)
	}
	second, err := NewRepository("did:example:bob", blocks, &testActor{}, testSigner{})
	if err != nil {
		t.Fatal(err)
	}
	if first.blockMu == nil || first.blockMu != second.blockMu {
		t.Fatal("shared blockstore did not share the staging lock")
	}
}
