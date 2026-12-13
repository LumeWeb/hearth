package plc

import (
	"bytes"
	"context"
	"errors"
	"sync"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	hearth "go.lumeweb.com/hearth/core"
)

// Focused actor and block authority for the PLC package tests. It retains
// the same signed genesis and accepted-snapshot guards as the repository fixture.
type testBlocks struct {
	mu   sync.Mutex
	data map[string][]byte
}

func (b *testBlocks) Put(_ context.Context, id cid.Cid, data []byte) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	actual, err := id.Prefix().Sum(data)
	if err != nil || !actual.Equals(id) {
		return hearth.ErrInvalid
	}
	if b.data == nil {
		b.data = make(map[string][]byte)
	}
	b.data[id.String()] = bytes.Clone(data)
	return nil
}
func (b *testBlocks) Get(_ context.Context, id cid.Cid) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	data, ok := b.data[id.String()]
	if !ok {
		return nil, hearth.ErrNotFound
	}
	return bytes.Clone(data), nil
}

type testSigner struct{ key atcrypto.PrivateKey }

func (s testSigner) PublicKey(context.Context) (atcrypto.PublicKey, error) { return s.key.PublicKey() }
func (s testSigner) Sign(_ context.Context, raw []byte) ([]byte, error) {
	return s.key.HashAndSign(raw)
}

type testActor struct {
	mu       sync.Mutex
	snapshot hearth.Snapshot
	phase    hearth.AccountPhase
	present  bool
	receipts map[string]hearth.Receipt
}

func (a *testActor) RecordCount(_ context.Context) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.present {
		return 0, hearth.ErrNotFound
	}
	return len(a.snapshot.Records), nil
}

func (a *testActor) Current(_ context.Context) (hearth.Snapshot, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.present {
		return hearth.Snapshot{}, hearth.ErrNotFound
	}
	return cloneSnapshot(a.snapshot), nil
}
func (a *testActor) Accepted(_ context.Context, id string) (hearth.Receipt, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	r, ok := a.receipts[id]
	if !ok {
		return hearth.Receipt{}, hearth.ErrNotFound
	}
	r.Snapshot = cloneSnapshot(r.Snapshot)
	return r, nil
}
func (a *testActor) AcceptDelta(ctx context.Context, expected cid.Cid, next hearth.Snapshot, intent hearth.Intent, token hearth.RequestToken) error {
	return a.Accept(ctx, expected, next, intent, token)
}

func (a *testActor) Accept(_ context.Context, expected cid.Cid, next hearth.Snapshot, intent hearth.Intent, token hearth.RequestToken) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, ok := a.receipts[token.ID]; ok {
		return hearth.ErrConflict
	}
	if a.present && a.phase != hearth.AccountActive {
		return hearth.ErrDenied
	}
	var old *hearth.Snapshot
	if a.present {
		old = &a.snapshot
	}
	if err := hearth.ValidateAcceptance(old, expected, next, intent); err != nil {
		return err
	}
	if a.receipts == nil {
		a.receipts = make(map[string]hearth.Receipt)
	}
	stored := cloneSnapshot(next)
	if next.Delta {
		stored = cloneSnapshot(a.snapshot)
		stored.Head = next.Head
		for _, change := range intent.Operations {
			if change.After.Defined() {
				stored.Records[change.Path] = change.After
			} else {
				delete(stored.Records, change.Path)
			}
		}
		stored.Delta = false
	}
	a.snapshot = stored
	a.present = true
	if a.phase == "" {
		a.phase = hearth.AccountActive
	}
	a.receipts[token.ID] = hearth.Receipt{Token: token, Snapshot: cloneSnapshot(stored)}
	return nil
}
func (a *testActor) Status(_ context.Context) (hearth.AccountPhase, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.present {
		return "", hearth.ErrNotFound
	}
	return a.phase, nil
}

type lifecycleGrant struct{ owner, published bool }

func (p *lifecycleGrant) AuthorizeOwner(_ context.Context, who hearth.Principal, did syntax.DID) error {
	if !p.owner || who.Subject != did || who.Proof == "" {
		return hearth.ErrDenied
	}
	return nil
}
func (p *lifecycleGrant) VerifyPublishedIdentity(context.Context, syntax.DID) error {
	if !p.published {
		return errors.New("identity unpublished")
	}
	return nil
}
