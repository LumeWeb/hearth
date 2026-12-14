package oauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func proofFixture(t *testing.T) (*ProofAuthority, *MemoryStore, *ecdsa.PrivateKey, time.Time) {
	t.Helper()
	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	store, err := NewMemoryStore("did:web:alice.example.com", "https://pds.example.com")
	if err != nil {
		t.Fatal(err)
	}
	authority, err := New(Config{Actor: "did:web:alice.example.com", Issuer: "https://pds.example.com", Store: store, Clock: func() time.Time { return now }, ReplayCapacity: 4096})
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return authority, store, key, now
}
func proofJWK(key *ecdsa.PrivateKey) map[string]any {
	return map[string]any{"kty": "EC", "crv": "P-256", "x": base64.RawURLEncoding.EncodeToString(key.X.FillBytes(make([]byte, 32))), "y": base64.RawURLEncoding.EncodeToString(key.Y.FillBytes(make([]byte, 32)))}
}
func signedDPoP(t *testing.T, key *ecdsa.PrivateKey, nonce, jti, method, target string, issued int64, access string, mutate func(map[string]any, map[string]any)) string {
	t.Helper()
	header := map[string]any{"typ": "dpop+jwt", "alg": "ES256", "jwk": proofJWK(key)}
	claims := map[string]any{"jti": jti, "htm": method, "htu": target, "iat": issued, "nonce": nonce}
	if access != "" {
		sum := sha256.Sum256([]byte(access))
		claims["ath"] = base64.RawURLEncoding.EncodeToString(sum[:])
	}
	if mutate != nil {
		mutate(header, claims)
	}
	hb, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	cb, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	encoded := base64.RawURLEncoding.EncodeToString(hb) + "." + base64.RawURLEncoding.EncodeToString(cb)
	digest := sha256.Sum256([]byte(encoded))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	signature := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
	return encoded + "." + base64.RawURLEncoding.EncodeToString(signature)
}
func jwkThumbprint(key *ecdsa.PrivateKey) string {
	jwk := proofJWK(key)
	raw := []byte(`{"crv":"P-256","kty":"EC","x":"` + jwk["x"].(string) + `","y":"` + jwk["y"].(string) + `"}`)
	hash := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(hash[:])
}

func TestProofJWKRejectsOffCurveCoordinates(t *testing.T) {
	zero := base64.RawURLEncoding.EncodeToString(make([]byte, 32))
	raw, err := json.Marshal(map[string]string{"kty": "EC", "crv": "P-256", "x": zero, "y": zero})
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err = parseKey(raw); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("off-curve JWK accepted: %v", err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(proofJWK(key))
	if err != nil {
		t.Fatal(err)
	}
	parsed, jkt, err := parseKey(raw)
	if err != nil || !parsed.Equal(&key.PublicKey) || jkt != jwkThumbprint(key) {
		t.Fatalf("valid JWK changed: %v", err)
	}
}

func TestDPoPNonceAndReplayPersistIndependentlyAcrossAuthorityReopen(t *testing.T) {
	ctx := context.Background()
	auth, store, key, now := proofFixture(t)
	nonce, err := auth.Nonce(ctx, AuthorizationServer)
	if err != nil {
		t.Fatal(err)
	}
	assertion := signedDPoP(t, key, nonce, "one-jti", "POST", "https://pds.example.com/oauth/par", now.Unix(), "", nil)
	jkt := jwkThumbprint(key)
	verified, err := auth.CheckASProof(ctx, assertion, "POST", "https://pds.example.com/oauth/par", jkt)
	var oldCallerProof ProofKey
	if err != nil {
		t.Fatalf("AS possession: %+v %v", verified, err)
	}
	oldCallerProof = verified
	if oldCallerProof.JKT != jkt {
		t.Fatalf("AS possession: %+v %v", verified, err)
	}
	restarted, err := New(Config{Actor: "did:web:alice.example.com", Issuer: "https://pds.example.com", Store: store, Clock: func() time.Time { return now }, ReplayCapacity: 4096})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = restarted.CheckASProof(ctx, assertion, "POST", "https://pds.example.com/oauth/par", jkt); !errors.Is(err, ErrReplay) {
		t.Fatalf("replayed proof survived restart: %v", err)
	}
	wrong := signedDPoP(t, key, nonce, "next-jti", "POST", "https://pds.example.com/oauth/par", now.Unix(), "", func(header, claims map[string]any) { header["crit"] = []string{"unsafe"} })
	if _, err = restarted.CheckASProof(ctx, wrong, "POST", "https://pds.example.com/oauth/par", jkt); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("critical JOSE extension accepted: %v", err)
	}
	resourceNonce, err := restarted.Nonce(ctx, ResourceServer)
	if err != nil {
		t.Fatal(err)
	}
	resource := signedDPoP(t, key, resourceNonce, "resource-jti", "GET", "https://pds.example.com/xrpc/app.bsky.feed.getTimeline", now.Unix(), "opaque-access", nil)
	if _, err = restarted.CheckResourceProof(ctx, resource, "GET", "https://pds.example.com/xrpc/app.bsky.feed.getTimeline", []byte("fixture-mismatch-value"), jkt); !errors.Is(err, ErrInvalidProof) {
		t.Fatalf("DPoP ath not tied to token: %v", err)
	}
	if _, err = restarted.CheckResourceProof(ctx, resource, "GET", "https://pds.example.com/xrpc/app.bsky.feed.getTimeline", []byte("opaque-access"), jkt); err != nil {
		t.Fatal(err)
	}
	if _, err = restarted.CheckResourceProof(ctx, resource, "GET", "https://pds.example.com/xrpc/app.bsky.feed.getTimeline", []byte("opaque-access"), jkt); !errors.Is(err, ErrReplay) {
		t.Fatalf("resource proof replay: %v", err)
	}
	if err = restarted.Reset(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err = restarted.CheckASProof(ctx, signedDPoP(t, key, nonce, "after-reset", "POST", "https://pds.example.com/oauth/par", now.Unix(), "", nil), "POST", "https://pds.example.com/oauth/par", jkt); !errors.Is(err, ErrNonce) {
		t.Fatalf("nonce survived authority reset: %v", err)
	}
	snap, err := store.Load(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(snap.Bytes()), "opaque-access") {
		t.Fatal("private OAuth state serialized raw access token")
	}
	for _, formatted := range []string{fmt.Sprintf("%v", snap), fmt.Sprintf("%+v", snap), fmt.Sprintf("%#v", snap)} {
		if strings.Contains(formatted, nonce) || strings.Contains(formatted, "did:web:alice.example.com") || strings.Contains(formatted, "oauth1.") || !strings.Contains(formatted, "redacted") {
			t.Fatalf("private snapshot formatting: %s", formatted)
		}
	}
	v, err := decode(snap)
	if err != nil {
		t.Fatal(err)
	}
	v.Revision = 1
	replaced, err := encode(v)
	if err != nil {
		t.Fatal(err)
	}
	if err = ValidateReplacement("did:web:alice.example.com", "https://pds.example.com", snap, replaced); !errors.Is(err, ErrConflict) {
		t.Fatalf("rollback revision accepted: %v", err)
	}
}

func decodeSnapshotState(store *MemoryStore) (state, error) {
	snapshot, err := store.Load(context.Background())
	if err != nil {
		return state{}, err
	}
	return decode(snapshot)
}

func TestDPoPPreviousNonceHasGraceAfterRotation(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	store, err := NewMemoryStore("did:web:alice.example.com", "https://pds.example.com")
	if err != nil {
		t.Fatal(err)
	}
	auth, err := New(Config{Actor: "did:web:alice.example.com", Issuer: "https://pds.example.com", Store: store, Clock: func() time.Time { return now }, ReplayCapacity: 4096})
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := auth.Nonce(ctx, AuthorizationServer)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(121 * time.Second)
	if _, err = auth.Nonce(ctx, AuthorizationServer); err != nil {
		t.Fatal(err)
	}
	first := signedDPoP(t, key, nonce, "grace-first", "POST", "https://pds.example.com/oauth/par", now.Unix(), "", nil)
	if _, err = auth.CheckASProof(ctx, first, "POST", "https://pds.example.com/oauth/par", jwkThumbprint(key)); err != nil {
		t.Fatalf("retired nonce inside grace: %v", err)
	}
	now = now.Add(31 * time.Second)
	late := signedDPoP(t, key, nonce, "grace-late", "POST", "https://pds.example.com/oauth/par", now.Unix(), "", nil)
	if _, err = auth.CheckASProof(ctx, late, "POST", "https://pds.example.com/oauth/par", jwkThumbprint(key)); !errors.Is(err, ErrNonce) {
		t.Fatalf("retired nonce after grace: %v", err)
	}
}

func TestDPoPReplaySurvivesAcceptanceBoundary(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 6, 1, 10, 0, 0, 0, time.UTC)
	store, err := NewMemoryStore("did:web:alice.example.com", "https://pds.example.com")
	if err != nil {
		t.Fatal(err)
	}
	auth, err := New(Config{Actor: "did:web:alice.example.com", Issuer: "https://pds.example.com", Store: store, Clock: func() time.Time { return now }, ReplayCapacity: 4096})
	if err != nil {
		t.Fatal(err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := auth.Nonce(ctx, AuthorizationServer)
	if err != nil {
		t.Fatal(err)
	}
	assertion := signedDPoP(t, key, nonce, "boundary", "POST", "https://pds.example.com/oauth/par", now.Unix()+30, "", nil)
	if _, err = auth.CheckASProof(ctx, assertion, "POST", "https://pds.example.com/oauth/par", jwkThumbprint(key)); err != nil {
		t.Fatal(err)
	}
	now = now.Add(150 * time.Second)
	if _, err = auth.CheckASProof(ctx, assertion, "POST", "https://pds.example.com/oauth/par", jwkThumbprint(key)); !errors.Is(err, ErrReplay) {
		t.Fatalf("proof at replay expiry: %v", err)
	}
}

func TestDPoPMissingOrMalformedNonceReturnsErrNonce(t *testing.T) {
	ctx := context.Background()
	auth, _, key, now := proofFixture(t)
	cases := []struct {
		name   string
		value  string
		mutate func(map[string]any, map[string]any)
	}{
		{"missing", "", func(_ map[string]any, claims map[string]any) { delete(claims, "nonce") }},
		{"malformed", "bad", nil},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assertion := signedDPoP(t, key, tc.value, tc.name, "POST", "https://pds.example.com/oauth/par", now.Unix(), "", tc.mutate)
			if _, err := auth.CheckASProof(ctx, assertion, "POST", "https://pds.example.com/oauth/par", jwkThumbprint(key)); !errors.Is(err, ErrNonce) {
				t.Fatalf("nonce error: %v", err)
			}
		})
	}
}
