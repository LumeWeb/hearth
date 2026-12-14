package legacyauth_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	la "go.lumeweb.com/hearth/legacyauth"
)

func TestRateLimitCountsFailuresAndAllowsSuccessfulLogins(t *testing.T) {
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
	store, err := la.NewMemoryStore(binding)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	authority, err := la.New(la.Config{
		Binding: binding,
		Store:   store,
		Handle:  "alice.example.com",
		Clock:   func() time.Time { return now },
	})
	if err != nil {
		t.Fatal(err)
	}
	if err = authority.Initialize(ctx, testOwnerValue); err != nil {
		t.Fatal(err)
	}
	for i := range 12 {
		if err = authority.CheckOwner(ctx, "alice.example.com", testOwnerValue); err != nil {
			t.Fatalf("successful check %d: %v", i, err)
		}
	}
	for i := range 3 {
		if _, err = authority.Login(ctx, "alice.example.com", "wrong-value"); !errors.Is(err, la.ErrAuthentication) {
			t.Fatalf("failed login %d: %v", i, err)
		}
	}
	if _, err = authority.Login(ctx, "alice.example.com", testOwnerValue); err != nil {
		t.Fatalf("successful login after failures: %v", err)
	}
	for i := range 6 {
		if _, err = authority.Login(ctx, "alice.example.com", "wrong-value"); !errors.Is(err, la.ErrAuthentication) {
			t.Fatalf("failed login after success %d: %v", i, err)
		}
	}
	if _, err = authority.Login(ctx, "alice.example.com", "wrong-value"); !errors.Is(err, la.ErrAuthentication) {
		t.Fatalf("failure at the limit: %v", err)
	}
	if _, err = authority.Login(ctx, "alice.example.com", "wrong-value"); !errors.Is(err, la.ErrRateLimited) {
		t.Fatalf("failed login after limit: %v", err)
	}
	now = now.Add(61 * time.Second)
	if err = authority.CheckOwner(ctx, "alice.example.com", testOwnerValue); err != nil {
		t.Fatalf("successful check after window: %v", err)
	}
	if _, err = authority.Login(ctx, "alice.example.com", "wrong-value"); !errors.Is(err, la.ErrAuthentication) {
		t.Fatalf("failed login after window: %v", err)
	}
}

func TestInitializeCountsFailedPasswordChecks(t *testing.T) {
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
	store, err := la.NewMemoryStore(binding)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 6, 1, 12, 0, 0, 0, time.UTC)
	open := func() *la.Authority {
		t.Helper()
		authority, err := la.New(la.Config{
			Binding: binding,
			Store:   store,
			Handle:  "alice.example.com",
			Clock:   func() time.Time { return now },
		})
		if err != nil {
			t.Fatal(err)
		}
		return authority
	}
	if err = open().Initialize(ctx, testOwnerValue); err != nil {
		t.Fatal(err)
	}
	restarted := open()
	for i := range 10 {
		if err = restarted.Initialize(ctx, "wrong-value"); !errors.Is(err, la.ErrAuthentication) {
			t.Fatalf("failed initialize %d: %v", i, err)
		}
	}
	if err = restarted.Initialize(ctx, "wrong-value"); !errors.Is(err, la.ErrRateLimited) {
		t.Fatalf("failed initialize after limit: %v", err)
	}
	now = now.Add(61 * time.Second)
	if err = restarted.Initialize(ctx, testOwnerValue); err != nil {
		t.Fatalf("initialize after window: %v", err)
	}
}
