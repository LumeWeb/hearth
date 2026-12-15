package legacyauth_test

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	la "go.lumeweb.com/hearth/legacyauth"
)

type fileStore struct {
	mu      sync.Mutex
	path    string
	binding la.Binding
}

func (s *fileStore) Load(_ context.Context) (la.Snapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		return la.Snapshot{}, nil
	}
	if err != nil {
		return la.Snapshot{}, err
	}
	return la.DecodeSnapshot(raw)
}
func (s *fileStore) CompareAndSwap(_ context.Context, before, after la.Snapshot) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, os.ErrNotExist) {
		raw = nil
	} else if err != nil {
		return err
	}
	var now la.Snapshot
	if len(raw) > 0 {
		now, err = la.DecodeSnapshot(raw)
		if err != nil {
			return err
		}
	}
	if now != before {
		return la.ErrConflict
	}
	if err = la.ValidateReplacement(s.binding, before, after); err != nil {
		return err
	}
	return os.WriteFile(s.path, after.Bytes(), 0600)
}

func TestCredentialsReopenAndLiveRevocationAcrossSeparateAuthority(t *testing.T) {
	ctx := context.Background()
	key, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	binding := la.Binding{Actor: "did:example:alice", Service: "did:example:pds", RepoPublicKey: public.DIDKey()}
	state := &fileStore{path: filepath.Join(t.TempDir(), "secrets"), binding: binding}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	open := func() *la.Authority {
		t.Helper()
		a, e := la.New(la.Config{Binding: binding, Store: state, Handle: "alice.example.com", Clock: func() time.Time { return now }})
		if e != nil {
			t.Fatal(e)
		}
		return a
	}
	first := open()
	if err = first.Initialize(ctx, testOwnerValue); err != nil {
		t.Fatal(err)
	}
	owner, err := first.LoginOwner(ctx, "alice.example.com", testOwnerValue)
	if err != nil {
		t.Fatal(err)
	}
	proof, err := first.Verify(ctx, owner.AccessJWT, la.AccessUse)
	if err != nil || proof.Class != la.Owner {
		t.Fatalf("owner auth: %+v %v", proof, err)
	}
	app, err := first.CreateApp(ctx, proof.Reference, "unprivileged", false)
	if err != nil {
		t.Fatal(err)
	}
	if app.Password == "" {
		t.Fatal("generated app secret missing")
	}
	privileged, err := first.CreateApp(ctx, proof.Reference, "privileged", true)
	if err != nil {
		t.Fatal(err)
	}
	if !privileged.Privileged || privileged.Password == "" {
		t.Fatalf("privileged app descriptor: %+v", privileged)
	}
	fresh := open()
	if err = fresh.Initialize(ctx, testOwnerValue); err != nil {
		t.Fatal(err)
	}
	if err = fresh.Initialize(ctx, testOwnerValue); !errors.Is(err, la.ErrInvalid) {
		t.Fatalf("ready instance reinitialized: %v", err)
	}
	appSession, err := fresh.Login(ctx, binding.Actor.String(), app.Password)
	if err != nil {
		t.Fatal(err)
	}
	appAccess, err := fresh.Verify(ctx, appSession.AccessJWT, la.AccessUse)
	if err != nil || appAccess.Class != la.App {
		t.Fatalf("app class: %+v %v", appAccess, err)
	}
	if err = fresh.AuthorizeReference(ctx, appAccess.Reference, la.NeedOwnerSession); !errors.Is(err, la.ErrDenied) {
		t.Fatalf("app gained owner access: %v", err)
	}
	if err = fresh.CheckOwner(ctx, "alice.example.com", app.Password); !errors.Is(err, la.ErrAuthentication) {
		t.Fatalf("app password gained master access: %v", err)
	}
	newer, err := fresh.Refresh(ctx, appSession.RefreshJWT)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = first.Verify(ctx, appSession.AccessJWT, la.AccessUse); !errors.Is(err, la.ErrAuthentication) {
		t.Fatalf("old access survived rotation: %v", err)
	}
	if err = first.AuthorizeReference(ctx, appAccess.Reference, la.NeedAnySession); !errors.Is(err, la.ErrDenied) {
		t.Fatalf("stale reference survived rotation: %v", err)
	}
	if err = first.RevokeApp(ctx, proof.Reference, "unprivileged"); err != nil {
		t.Fatal(err)
	}
	if _, err = fresh.Verify(ctx, newer.AccessJWT, la.AccessUse); !errors.Is(err, la.ErrAuthentication) {
		t.Fatalf("revoked app access survived: %v", err)
	}
	reset := open()
	if err = reset.Reset(ctx, testNewOwnerValue); err != nil {
		t.Fatal(err)
	}
	if _, err = first.Verify(ctx, owner.AccessJWT, la.AccessUse); !errors.Is(err, la.ErrAuthentication) {
		t.Fatalf("owner session survived reset: %v", err)
	}
	if err = reset.CheckOwner(ctx, "alice.example.com", testOwnerValue); !errors.Is(err, la.ErrAuthentication) {
		t.Fatalf("old owner password survived reset: %v", err)
	}
	if err = reset.CheckOwner(ctx, "alice.example.com", testNewOwnerValue); err != nil {
		t.Fatal(err)
	}
}
