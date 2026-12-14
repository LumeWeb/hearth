package oauth

import (
	"context"
	"errors"
	"net/http/httptest"
	"testing"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/core"
	pdshttp "go.lumeweb.com/hearth/transport/http"
)

func TestResourceAuthorizerRequiresDPoPPossessionAndLiveGenericGrant(t *testing.T) {
	proof, _, key, now := proofFixture(t)
	s, err := NewServer(ServerConfig{Proof: proof.config, Documents: fixtureDocuments{}, Authenticate: func(context.Context, string, string) (syntax.DID, error) { return "", ErrInvalidToken }})
	if err != nil {
		t.Fatal(err)
	}
	accessValue := "fixture-access-value"
	keyJKT := jwkThumbprint(key)
	id, familyKey, code := digest([]byte("family")), digest([]byte("fixture-key")), digest([]byte("code"))
	if err = proof.change(context.Background(), func(v *state, at int64) error {
		v.Service = &serviceState{Version: 1, Families: []familyRecord{{ID: id, Client: "http://localhost", Scope: "atproto", JKT: keyJKT, Method: "none", Key: familyKey, AccessHash: digest([]byte(accessValue)), RefreshHash: digest([]byte("fixture-refresh")), Refresh: true, Until: at + 300, AccessUntil: at + 300, Receipt: redemptionReceipt{CodeHash: code, Challenge: digest([]byte("challenge")), Redirect: "http://127.0.0.1/", Application: "native"}}}}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	a := ResourceAuthorizer{Server: s}
	req := httptest.NewRequest("GET", "https://pds.example.com/xrpc/com.atproto.repo.getRecord?repo=did%3Aweb%3Aalice.example.com", nil)
	req.Header.Set("Authorization", "Bearer "+accessValue)
	if _, err = a.Authenticate(httptest.NewRecorder(), req, false); err == nil {
		t.Fatal("Bearer credential accepted as OAuth")
	}
	req.Header.Set("Authorization", "DPoP "+accessValue)
	if _, err = a.Authenticate(httptest.NewRecorder(), req, false); err == nil {
		t.Fatal("absent proof accepted")
	}
	nonce, err := s.CurrentNonce(context.Background(), ResourceServer)
	if err != nil {
		t.Fatal(err)
	}
	jwt := signedDPoP(t, key, nonce, "resource-once", "GET", "https://pds.example.com/xrpc/com.atproto.repo.getRecord", now.Unix(), accessValue, nil)
	req.Header.Set("DPoP", jwt)
	if _, err = a.Authenticate(httptest.NewRecorder(), req, true); !errors.Is(err, core.ErrDenied) {
		t.Fatalf("authentication-only scope got generic access: %v", err)
	}
	if _, err = a.Authenticate(httptest.NewRecorder(), req, false); !errors.Is(err, ErrReplay) {
		t.Fatalf("scope-denied proof replay: %v", err)
	}
	if _, ok := err.(*pdshttp.AuthorizationChallenge); !ok {
		t.Fatalf("missing protocol challenge: %v", err)
	}
}
