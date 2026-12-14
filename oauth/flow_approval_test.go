package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/syntax"
)

const testOwnerValue = "fixture-owner-value"

func TestOAuthBrowserPARAndApproval(t *testing.T) {
	a, store, key, now := proofFixture(t)
	authenticator := func(_ context.Context, id, password string) (syntax.DID, error) {
		if id == "alice" && password == testOwnerValue {
			return "did:web:alice.example.com", nil
		}
		return "", ErrInvalidToken
	}
	server, err := NewServer(ServerConfig{Proof: a.config, Authenticate: authenticator, Documents: documentMap{}, Handle: "alice.example.com"})
	if err != nil {
		t.Fatal(err)
	}
	request := func(method, path string, form url.Values, proof, cookie string) *httptest.ResponseRecorder {
		t.Helper()
		var body *strings.Reader
		if form == nil {
			body = strings.NewReader("")
		} else {
			body = strings.NewReader(form.Encode())
		}
		r := httptest.NewRequest(method, "https://pds.example.com"+path, body)
		if form != nil {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		}
		if proof != "" {
			r.Header.Set("DPoP", proof)
		}
		if cookie != "" {
			r.Header.Set("Cookie", cookie)
		}
		if method == "POST" && strings.HasPrefix(path, "/oauth/authorize") {
			r.Header.Set("Origin", "https://pds.example.com")
		}
		w := httptest.NewRecorder()
		server.ServeHTTP(w, r)
		return w
	}
	verifier := strings.Repeat("v", 43)
	challengeRaw := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(challengeRaw[:])
	clientID := "http://localhost?scope=atproto+transition%3Ageneric&redirect_uri=http%3A%2F%2F127.0.0.1%3A34567%2Fcallback"
	par := url.Values{"client_id": {clientID}, "response_type": {"code"}, "response_mode": {"query"}, "redirect_uri": {"http://127.0.0.1:34567/callback"}, "scope": {"atproto transition:generic"}, "state": {"client-csrf"}, "code_challenge": {challenge}, "code_challenge_method": {"S256"}, "resource": {"https://pds.example.com"}}
	nonce, err := server.CurrentNonce(context.Background(), AuthorizationServer)
	if err != nil {
		t.Fatal(err)
	}
	signed := func(jti, path string) string {
		return signedDPoP(t, key, nonce, jti, "POST", "https://pds.example.com"+path, now.Unix(), "", nil)
	}
	pushed := request("POST", "/oauth/par", par, signed("push", "/oauth/par"), "")
	if pushed.Code != http.StatusCreated {
		t.Fatalf("PAR %d: %s", pushed.Code, pushed.Body.String())
	}
	var parResult struct {
		URI string `json:"request_uri"`
	}
	if err = json.Unmarshal(pushed.Body.Bytes(), &parResult); err != nil || parResult.URI == "" {
		t.Fatalf("PAR result: %+v %v", parResult, err)
	}
	query := "?request_uri=" + url.QueryEscape(parResult.URI) + "&client_id=" + url.QueryEscape(clientID)
	login := request("GET", "/oauth/authorize"+query, nil, "", "")
	if login.Code != 200 || !strings.Contains(login.Body.String(), "Owner username") {
		t.Fatalf("login page: %d %s", login.Code, login.Body.String())
	}
	cookie := login.Result().Cookies()[0]
	state, err := decodeSnapshotState(store)
	if err != nil {
		t.Fatal(err)
	}
	csrf := state.Service.Browsers[0].CSRF
	form := url.Values{"request_uri": {parResult.URI}, "client_id": {clientID}, "csrf": {csrf}, "action": {"login"}, "username": {"alice"}, "password": {testOwnerValue}}
	logged := request("POST", "/oauth/authorize", form, "", cookie.String())
	if logged.Code != 200 {
		t.Fatalf("login %d: %s", logged.Code, logged.Body.String())
	}
	form = url.Values{"request_uri": {parResult.URI}, "client_id": {clientID}, "csrf": {csrf}, "action": {"approve"}, "generic": {"yes"}}
	approved := request("POST", "/oauth/authorize", form, "", cookie.String())
	if approved.Code != http.StatusSeeOther {
		t.Fatalf("approval %d: %s", approved.Code, approved.Body.String())
	}
	redirect, err := url.Parse(approved.Header().Get("Location"))
	if err != nil || redirect.Query().Get("code") == "" || redirect.Query().Get("state") != "client-csrf" {
		t.Fatalf("callback: %s %v", approved.Header().Get("Location"), err)
	}
}

func TestOAuthSessionsRequiresBrowserSession(t *testing.T) {
	a, store, _, _ := proofFixture(t)
	server, err := NewServer(ServerConfig{Proof: a.config, Authenticate: func(context.Context, string, string) (syntax.DID, error) { return "", ErrInvalidToken }, Documents: documentMap{}})
	if err != nil {
		t.Fatal(err)
	}
	before, err := store.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "https://pds.example.com/oauth/sessions", nil)
	w := httptest.NewRecorder()
	server.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	after, err := store.Load(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if after != before {
		t.Fatal("cookieless sessions request persisted browser state")
	}
}
