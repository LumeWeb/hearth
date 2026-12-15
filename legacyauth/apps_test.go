package legacyauth_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	la "go.lumeweb.com/hearth/legacyauth"
)

func tokenScope(t *testing.T, raw string) string {
	t.Helper()
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		t.Fatalf("token is not a JWT: %q", raw)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		Scope string `json:"scope"`
	}
	if err = json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	return claims.Scope
}

func snapshotVersion(t *testing.T, store la.StateStore) int {
	t.Helper()
	snapshot, err := store.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	var persisted struct {
		Version int `json:"Version"`
	}
	if err = json.Unmarshal(snapshot.Bytes(), &persisted); err != nil {
		t.Fatal(err)
	}
	return persisted.Version
}

func TestPrivilegedAppPasswordScopesAndManagement(t *testing.T) {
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
		authority, e := la.New(la.Config{Binding: binding, Store: store, Handle: "alice.example.com", Clock: func() time.Time { return now }})
		if e != nil {
			t.Fatal(e)
		}
		if e = authority.Initialize(ctx, testOwnerValue); e != nil {
			t.Fatal(e)
		}
		return authority
	}
	authority := open()
	ownerPair, err := authority.LoginOwner(ctx, "alice.example.com", testOwnerValue)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := authority.Verify(ctx, ownerPair.AccessJWT, la.AccessUse)
	if err != nil || owner.Class != la.Owner || owner.Privileged {
		t.Fatalf("owner access: %+v %v", owner, err)
	}
	if err = authority.AuthorizeReference(ctx, owner.Reference, la.NeedPrivilegedSession); err != nil {
		t.Fatalf("owner denied privileged access: %v", err)
	}
	normal, err := authority.CreateApp(ctx, owner.Reference, "client", false)
	if err != nil {
		t.Fatal(err)
	}
	if version := snapshotVersion(t, store); version != 1 {
		t.Fatalf("normal app snapshot version = %d", version)
	}
	privileged, err := authority.CreateApp(ctx, owner.Reference, "privileged", true)
	if err != nil {
		t.Fatal(err)
	}
	if normal.Privileged || !privileged.Privileged {
		t.Fatalf("descriptor flags: normal=%v privileged=%v", normal.Privileged, privileged.Privileged)
	}
	if version := snapshotVersion(t, store); version != 2 {
		t.Fatalf("privileged app snapshot version = %d", version)
	}

	normalPair, err := authority.Login(ctx, "alice.example.com", normal.Password)
	if err != nil {
		t.Fatal(err)
	}
	privilegedPair, err := authority.Login(ctx, "alice.example.com", privileged.Password)
	if err != nil {
		t.Fatal(err)
	}
	if got := tokenScope(t, normalPair.AccessJWT); got != "com.atproto.appPass" {
		t.Fatalf("normal scope = %q", got)
	}
	if got := tokenScope(t, privilegedPair.AccessJWT); got != "com.atproto.appPassPrivileged" {
		t.Fatalf("privileged scope = %q", got)
	}
	normalAccess, err := authority.Verify(ctx, normalPair.AccessJWT, la.AccessUse)
	if err != nil || normalAccess.Class != la.App || normalAccess.Privileged {
		t.Fatalf("normal access: %+v %v", normalAccess, err)
	}
	privilegedAccess, err := authority.Verify(ctx, privilegedPair.AccessJWT, la.AccessUse)
	if err != nil || privilegedAccess.Class != la.App || !privilegedAccess.Privileged {
		t.Fatalf("privileged access: %+v %v", privilegedAccess, err)
	}

	if err = authority.AuthorizeReference(ctx, normalAccess.Reference, la.NeedPrivilegedSession); !errors.Is(err, la.ErrDenied) {
		t.Fatalf("normal app gained privileged access: %v", err)
	}
	if err = authority.AuthorizeReference(ctx, privilegedAccess.Reference, la.NeedPrivilegedSession); err != nil {
		t.Fatalf("privileged app denied: %v", err)
	}
	if err = authority.AuthorizeReference(ctx, privilegedAccess.Reference, la.NeedOwnerSession); !errors.Is(err, la.ErrDenied) {
		t.Fatalf("privileged app gained owner access: %v", err)
	}
	if _, err = authority.CreateApp(ctx, normalAccess.Reference, "normal-created", false); !errors.Is(err, la.ErrDenied) {
		t.Fatalf("normal app created an app password: %v", err)
	}
	if _, err = authority.CreateApp(ctx, privilegedAccess.Reference, "privileged-created", false); !errors.Is(err, la.ErrDenied) {
		t.Fatalf("privileged app created an app password: %v", err)
	}

	if err = authority.RevokeApp(ctx, normalAccess.Reference, "privileged"); !errors.Is(err, la.ErrDenied) {
		t.Fatalf("normal app revoked a privileged app password: %v", err)
	}
	second, err := authority.CreateApp(ctx, owner.Reference, "second", false)
	if err != nil {
		t.Fatal(err)
	}
	if err = authority.RevokeApp(ctx, privilegedAccess.Reference, "second"); err != nil {
		t.Fatalf("privileged app revoked an app password: %v", err)
	}
	if _, err = authority.Login(ctx, "alice.example.com", second.Password); !errors.Is(err, la.ErrAuthentication) {
		t.Fatalf("revoked app password still logs in: %v", err)
	}
	ownerTarget, err := authority.CreateApp(ctx, owner.Reference, "owner-revoke", false)
	if err != nil {
		t.Fatal(err)
	}
	if err = authority.RevokeApp(ctx, owner.Reference, "owner-revoke"); err != nil {
		t.Fatalf("owner revoked an app password: %v", err)
	}
	if _, err = authority.Login(ctx, "alice.example.com", ownerTarget.Password); !errors.Is(err, la.ErrAuthentication) {
		t.Fatalf("owner-revoked app password still logs in: %v", err)
	}
	apps, err := authority.ListApps(ctx, normalAccess.Reference)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]la.AppDescriptor{}
	for _, app := range apps {
		byName[app.Name] = app
	}
	if len(apps) != 2 || byName["client"].Privileged || !byName["privileged"].Privileged {
		t.Fatalf("listed apps: %+v", apps)
	}

	refreshed, err := authority.Refresh(ctx, privilegedPair.RefreshJWT)
	if err != nil {
		t.Fatal(err)
	}
	if got := tokenScope(t, refreshed.AccessJWT); got != "com.atproto.appPassPrivileged" {
		t.Fatalf("refreshed scope = %q", got)
	}
	if _, err = authority.Verify(ctx, privilegedPair.AccessJWT, la.AccessUse); !errors.Is(err, la.ErrAuthentication) {
		t.Fatalf("old privileged access survived refresh: %v", err)
	}
	refreshedAccess, err := authority.Verify(ctx, refreshed.AccessJWT, la.AccessUse)
	if err != nil || refreshedAccess.Class != la.App || !refreshedAccess.Privileged {
		t.Fatalf("refreshed privileged access: %+v %v", refreshedAccess, err)
	}

	reopened := open()
	reopenedPair, err := reopened.Login(ctx, "alice.example.com", privileged.Password)
	if err != nil {
		t.Fatalf("privileged login after reopen: %v", err)
	}
	if got := tokenScope(t, reopenedPair.AccessJWT); got != "com.atproto.appPassPrivileged" {
		t.Fatalf("reopened scope = %q", got)
	}
	reopenedAccess, err := reopened.Verify(ctx, reopenedPair.AccessJWT, la.AccessUse)
	if err != nil || !reopenedAccess.Privileged {
		t.Fatalf("reopened access: %+v %v", reopenedAccess, err)
	}
	apps, err = reopened.ListApps(ctx, reopenedAccess.Reference)
	if err != nil {
		t.Fatal(err)
	}
	byName = map[string]la.AppDescriptor{}
	for _, app := range apps {
		byName[app.Name] = app
	}
	if len(apps) != 2 || !byName["privileged"].Privileged {
		t.Fatalf("reopened listed apps: %+v", apps)
	}
}

func TestVersionOneSnapshotRejectsPrivilegedAppClass(t *testing.T) {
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
	authority, err := la.New(la.Config{Binding: binding, Store: store, Handle: "alice.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if err = authority.Initialize(ctx, testOwnerValue); err != nil {
		t.Fatal(err)
	}
	owner, err := authority.LoginOwner(ctx, "alice.example.com", testOwnerValue)
	if err != nil {
		t.Fatal(err)
	}
	access, err := authority.Verify(ctx, owner.AccessJWT, la.AccessUse)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = authority.CreateApp(ctx, access.Reference, "privileged", true); err != nil {
		t.Fatal(err)
	}
	snapshot, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err = json.Unmarshal(snapshot.Bytes(), &document); err != nil {
		t.Fatal(err)
	}
	document["Version"] = 1
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = la.DecodeSnapshot(raw); !errors.Is(err, la.ErrCorrupt) {
		t.Fatalf("version one snapshot with privileged app class: %v", err)
	}
}
