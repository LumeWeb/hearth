package legacyauth_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	la "go.lumeweb.com/hearth/legacyauth"
)

type interruptedStore struct {
	base     la.StateStore
	rejectAt int
	cancelAt int
	calls    int
	cancel   context.CancelFunc
}

func (s *interruptedStore) Load(ctx context.Context) (la.Snapshot, error) { return s.base.Load(ctx) }
func (s *interruptedStore) CompareAndSwap(ctx context.Context, old, next la.Snapshot) error {
	s.calls++
	if s.calls == s.rejectAt {
		return la.ErrUnavailable
	}
	if err := s.base.CompareAndSwap(ctx, old, next); err != nil {
		return err
	}
	if s.cancel != nil && s.calls == s.cancelAt {
		s.cancel()
	}
	return nil
}

func TestCredentialSnapshotRejectsTamperingAndNeverFormatsSecrets(t *testing.T) {
	ctx := context.Background()
	key, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	binding := la.Binding{Actor: "did:example:alice", Service: "did:example:pds", RepoPublicKey: pub.DIDKey()}
	state, err := la.NewMemoryStore(binding)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := la.New(la.Config{Binding: binding, Store: state, Handle: "alice.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if err = engine.Initialize(ctx, testOwnerValue); err != nil {
		t.Fatal(err)
	}
	original, err := state.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(fmt.Sprintf("%v %#v", original, original), testOwnerValue) || strings.Contains(fmt.Sprintf("%v %#v", engine, engine), testOwnerValue) {
		t.Fatal("credential authority formatted secrets")
	}
	if _, err = la.DecodeSnapshot(append(original.Bytes(), []byte(`{"Version":1}`)...)); !errors.Is(err, la.ErrCorrupt) {
		t.Fatalf("trailing object accepted: %v", err)
	}
	double := strings.Replace(string(original.Bytes()), `"Version":1`, `"Version":1,"Version":1`, 1)
	if _, err = la.DecodeSnapshot([]byte(double)); !errors.Is(err, la.ErrCorrupt) {
		t.Fatalf("duplicate JSON key accepted: %v", err)
	}
	var tampered map[string]any
	if err = json.Unmarshal(original.Bytes(), &tampered); err != nil {
		t.Fatal(err)
	}
	tampered["Revision"] = float64(2)
	tampered["JWTKey"] = base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	raw, err := json.Marshal(tampered)
	if err != nil {
		t.Fatal(err)
	}
	next, err := la.DecodeSnapshot(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err = la.ValidateReplacement(binding, original, next); !errors.Is(err, la.ErrCorrupt) {
		t.Fatalf("credential key changed without reset: %v", err)
	}
	foreign := binding
	foreign.Actor = "did:example:other"
	if err = original.ValidateBinding(foreign); !errors.Is(err, la.ErrCorrupt) {
		t.Fatalf("foreign credential snapshot accepted: %v", err)
	}
}
func TestFailedCredentialCASDoesNotReturnPreparedTokenAndKnownCommitWinsCancellation(t *testing.T) {
	ctx := context.Background()
	key, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	pub, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	binding := la.Binding{Actor: "did:example:alice", Service: "did:example:pds", RepoPublicKey: pub.DIDKey()}
	durable, err := la.NewMemoryStore(binding)
	if err != nil {
		t.Fatal(err)
	}
	open := func(store la.StateStore) *la.Authority {
		t.Helper()
		engine, err := la.New(la.Config{Binding: binding, Store: store, Handle: "alice.example.com"})
		if err != nil {
			t.Fatal(err)
		}
		return engine
	}
	first := open(durable)
	if err = first.Initialize(ctx, testOwnerValue); err != nil {
		t.Fatal(err)
	}
	failing := &interruptedStore{base: durable}
	attempt := open(failing)
	if err = attempt.Initialize(ctx, testOwnerValue); err != nil {
		t.Fatal(err)
	}
	failing.rejectAt = 3
	failing.calls = 0
	pair, err := attempt.Login(ctx, "alice.example.com", testOwnerValue)
	if !errors.Is(err, la.ErrUnavailable) || pair.AccessJWT != "" || pair.RefreshJWT != "" {
		t.Fatalf("failed session CAS returned credential material: %v %+v", err, pair)
	}
	after, err := durable.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var snapshot struct{ Sessions []json.RawMessage }
	if err = json.Unmarshal(after.Bytes(), &snapshot); err != nil || len(snapshot.Sessions) != 0 {
		t.Fatalf("failed session write became durable: %v %d", err, len(snapshot.Sessions))
	}
	lateCtx, cancel := context.WithCancel(ctx)
	late := &interruptedStore{base: durable, cancel: cancel}
	ready := open(late)
	if err = ready.Initialize(ctx, testOwnerValue); err != nil {
		t.Fatal(err)
	}
	late.cancelAt = 3
	late.calls = 0
	pair, err = ready.Login(lateCtx, "alice.example.com", testOwnerValue)
	if err != nil || pair.AccessJWT == "" {
		t.Fatalf("known committed session lost to late cancellation: %v", err)
	}
	verified, err := first.Verify(ctx, pair.AccessJWT, la.AccessUse)
	if err != nil || verified.Class != la.Owner {
		t.Fatalf("committed token not live: %+v %v", verified, err)
	}
}
