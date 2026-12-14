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
	"net/url"
	"testing"

	"github.com/bluesky-social/indigo/atproto/syntax"
)

type documentMap map[string][]byte

func (d documentMap) Fetch(_ context.Context, target string) ([]byte, error) {
	raw, ok := d[target]
	if !ok {
		return nil, ErrInvalidProof
	}
	return raw, nil
}
func assertionForTest(t *testing.T, key *ecdsa.PrivateKey, claims map[string]any) string {
	t.Helper()
	header, _ := json.Marshal(map[string]any{"alg": "ES256", "kid": "client-key"})
	body, _ := json.Marshal(claims)
	message := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(body)
	sum := sha256.Sum256([]byte(message))
	r, s, err := ecdsa.Sign(rand.Reader, key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return message + "." + base64.RawURLEncoding.EncodeToString(append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...))
}
func TestClientAssertionReplayAndObservedKeyRemoval(t *testing.T) {
	proof, store, dpop, now := proofFixture(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	clientID := "https://client.example.com/metadata.json"
	jwk := proofJWK(key)
	jwk["kid"] = "client-key"
	jwk["alg"] = "ES256"
	jwk["use"] = "sig"
	document, _ := json.Marshal(map[string]any{"client_id": clientID, "redirect_uris": []string{"https://client.example.com/callback"}, "scope": "atproto transition:generic", "grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"}, "application_type": "web", "token_endpoint_auth_method": "private_key_jwt", "dpop_bound_access_tokens": true, "jwks": map[string]any{"keys": []any{jwk}}})
	docs := documentMap{clientID: document}
	server, err := NewServer(ServerConfig{Proof: proof.config, Authenticate: func(context.Context, string, string) (syntax.DID, error) { return "", ErrInvalidToken }, Documents: docs})
	if err != nil {
		t.Fatal(err)
	}
	nonce, err := server.CurrentNonce(context.Background(), AuthorizationServer)
	if err != nil {
		t.Fatal(err)
	}
	dpopJWT := signedDPoP(t, dpop, nonce, "first", "POST", "https://pds.example.com/oauth/par", now.Unix(), "", nil)
	p, err := server.proof.verify(dpopJWT, "POST", "https://pds.example.com/oauth/par", nil, "", AuthorizationServer)
	if err != nil {
		t.Fatal(err)
	}
	assertion := assertionForTest(t, key, map[string]any{"iss": clientID, "sub": clientID, "aud": "https://pds.example.com", "jti": "one", "iat": now.Unix(), "exp": now.Unix() + 150})
	form := url.Values{"client_id": {clientID}, "client_assertion_type": {"urn:ietf:params:oauth:client-assertion-type:jwt-bearer"}, "client_assertion": {assertion}}
	c, err := server.authenticateClient(context.Background(), form, p)
	if err != nil || c.Key.ID != "client-key" {
		t.Fatalf("assertion: %+v %v", c, err)
	}
	if _, err = server.authenticateClient(context.Background(), form, p); !errors.Is(err, ErrReplay) {
		t.Fatalf("assertion replay: %v", err)
	}
	// A verifiable metadata update removing a registered client key revokes its
	// grants; an unavailable metadata document must not silently revoke them.
	err = server.proof.change(context.Background(), func(v *state, now int64) error {
		if v.Service == nil {
			return ErrCorrupt
		}
		v.Service.Families = append(v.Service.Families, familyRecord{ID: digest([]byte("family")), Client: clientID, Scope: "atproto", JKT: jwkThumbprint(dpop), KeyID: "client-key", KeyJKT: jwkThumbprint(key), Method: "private_key_jwt", Key: digest([]byte("fixture-key")), AccessHash: digest([]byte("fixture-access")), RefreshHash: digest([]byte("fixture-refresh")), Refresh: true, Until: now + 300, AccessUntil: now + 300, Receipt: redemptionReceipt{CodeHash: digest([]byte("code")), Challenge: digest([]byte("fixture-verifier")), Redirect: "https://client.example.com/callback", Application: "web"}})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	saved := docs[clientID]
	delete(docs, clientID)
	if _, err = server.client(context.Background(), clientID); err == nil {
		t.Fatal("unavailable metadata accepted")
	}
	v, err := decodeSnapshotState(store)
	if err != nil || v.Service.Families[0].Revoked {
		t.Fatalf("fetch failure revoked family: %v", err)
	}
	var meta map[string]any
	if err = json.Unmarshal(saved, &meta); err != nil {
		t.Fatal(err)
	}
	meta["jwks"] = map[string]any{"keys": []any{}}
	docs[clientID], _ = json.Marshal(meta)
	updated, err := server.client(context.Background(), clientID)
	if err != nil {
		t.Fatal(err)
	}
	if err = server.reconcileKeys(context.Background(), updated); err != nil {
		t.Fatal(err)
	}
	v, err = decodeSnapshotState(store)
	if err != nil || !v.Service.Families[0].Revoked {
		t.Fatalf("removed key retained family: %v", err)
	}
}
