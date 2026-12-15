package legacyauth_test

import (
	"context"
	"errors"
	"sync"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
	core "go.lumeweb.com/hearth/core"
	la "go.lumeweb.com/hearth/legacyauth"
)

type actorPhase struct {
	mu      sync.Mutex
	current core.AccountPhase
}

func (a *actorPhase) Status(context.Context) (core.AccountPhase, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.current, nil
}
func (a *actorPhase) Transition(_ context.Context, from, to core.AccountPhase) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.current != from {
		return core.ErrConflict
	}
	a.current = to
	return nil
}

func TestCredentialPolicyRenewsLiveClassAndPhaseSeparately(t *testing.T) {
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
	credentials, err := la.New(la.Config{Binding: binding, Store: store, Handle: "alice.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if err = credentials.Initialize(ctx, testOwnerValue); err != nil {
		t.Fatal(err)
	}
	ownerJWT, err := credentials.LoginOwner(ctx, "alice.example.com", testOwnerValue)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := credentials.Verify(ctx, ownerJWT.AccessJWT, la.AccessUse)
	if err != nil {
		t.Fatal(err)
	}
	app, err := credentials.CreateApp(ctx, owner.Reference, "client", false)
	if err != nil {
		t.Fatal(err)
	}
	appJWT, err := credentials.Login(ctx, "alice.example.com", app.Password)
	if err != nil {
		t.Fatal(err)
	}
	appAccess, err := credentials.Verify(ctx, appJWT.AccessJWT, la.AccessUse)
	if err != nil {
		t.Fatal(err)
	}
	privileged, err := credentials.CreateApp(ctx, owner.Reference, "privileged", true)
	if err != nil {
		t.Fatal(err)
	}
	privilegedJWT, err := credentials.Login(ctx, "alice.example.com", privileged.Password)
	if err != nil {
		t.Fatal(err)
	}
	privilegedAccess, err := credentials.Verify(ctx, privilegedJWT.AccessJWT, la.AccessUse)
	if err != nil || !privilegedAccess.Privileged {
		t.Fatalf("privileged access: %+v %v", privilegedAccess, err)
	}
	lifecycle := &actorPhase{current: core.AccountActive}
	publish := false
	policy, err := la.NewPolicy(credentials, lifecycle, func(context.Context, syntax.DID) error {
		if !publish {
			return core.ErrDenied
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	did := binding.Actor
	appPrincipal := core.Principal{Subject: did, Proof: string(appAccess.Reference)}
	privilegedPrincipal := core.Principal{Subject: did, Proof: string(privilegedAccess.Reference)}
	ownerPrincipal := core.Principal{Subject: did, Proof: string(owner.Reference)}
	if err = policy.AuthorizeRead(ctx, core.Principal{}, did); err != nil {
		t.Fatalf("public active read: %v", err)
	}
	if err = policy.AuthorizeWrite(ctx, appPrincipal, did); err != nil {
		t.Fatalf("app record mutation: %v", err)
	}
	if err = policy.AuthorizeOwner(ctx, appPrincipal, did); !errors.Is(err, la.ErrDenied) {
		t.Fatalf("app became owner: %v", err)
	}
	if err = policy.AuthorizePreferences(ctx, appPrincipal, did); !errors.Is(err, la.ErrDenied) {
		t.Fatalf("app read private preferences: %v", err)
	}
	if err = policy.AuthorizePrivileged(ctx, appPrincipal, did); !errors.Is(err, la.ErrDenied) {
		t.Fatalf("normal app gained privileged access: %v", err)
	}
	if err = policy.AuthorizePrivileged(ctx, privilegedPrincipal, did); err != nil {
		t.Fatalf("privileged app denied: %v", err)
	}
	if err = policy.AuthorizePrivileged(ctx, ownerPrincipal, did); err != nil {
		t.Fatalf("owner denied privileged access: %v", err)
	}
	if err = policy.AuthorizeOwner(ctx, privilegedPrincipal, did); !errors.Is(err, la.ErrDenied) {
		t.Fatalf("privileged app became owner: %v", err)
	}
	if err = policy.AuthorizeOwner(ctx, ownerPrincipal, did); err != nil {
		t.Fatal(err)
	}
	if err = credentials.RevokeSession(ctx, appJWT.RefreshJWT); err != nil {
		t.Fatal(err)
	}
	if err = policy.AuthorizeWrite(ctx, appPrincipal, did); !errors.Is(err, la.ErrDenied) {
		t.Fatalf("revoked grant remained cached: %v", err)
	}
	if err = lifecycle.Transition(ctx, core.AccountActive, core.AccountDeactivated); err != nil {
		t.Fatal(err)
	}
	if err = policy.AuthorizeRead(ctx, core.Principal{}, did); !errors.Is(err, core.ErrDenied) {
		t.Fatalf("deactivated public read: %v", err)
	}
	if err = policy.AuthorizeBlobInventory(ctx, ownerPrincipal, did, true); err != nil {
		t.Fatalf("owner missing-blob recovery during deactivation: %v", err)
	}
	if err = policy.AuthorizeBlobInventory(ctx, ownerPrincipal, did, false); !errors.Is(err, core.ErrDenied) {
		t.Fatalf("public blob visibility while inactive: %v", err)
	}
	if err = policy.VerifyPublishedIdentity(ctx, did); !errors.Is(err, core.ErrDenied) {
		t.Fatalf("identity assumed published: %v", err)
	}
	publish = true
	if err = policy.VerifyPublishedIdentity(ctx, did); err != nil {
		t.Fatal(err)
	}
}
