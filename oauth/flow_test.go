package oauth

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

type fixtureDocuments struct{}

func (fixtureDocuments) Fetch(context.Context, string) ([]byte, error) { return nil, ErrInvalidProof }

func TestOAuthBrowserPARCodeRefreshLiveResourceAndReset(t *testing.T) {
	a, store, key, now := proofFixture(t)
	authenticator := func(ctx context.Context, id, password string) (syntax.DID, error) {
		if id == "alice" && password == testOwnerValue {
			return "did:web:alice.example.com", nil
		}
		return "", ErrInvalidToken
	}
	server, err := NewServer(ServerConfig{Proof: a.config, Authenticate: authenticator, Documents: fixtureDocuments{}, Handle: "alice.example.com"})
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
	grant := url.Values{"client_id": {clientID}, "grant_type": {"authorization_code"}, "code": {redirect.Query().Get("code")}, "redirect_uri": {"http://127.0.0.1:34567/callback"}, "code_verifier": {verifier}}
	tokenReply := request("POST", "/oauth/token", grant, signed("redeem", "/oauth/token"), "")
	if tokenReply.Code != 200 {
		t.Fatalf("token %d: %s", tokenReply.Code, tokenReply.Body.String())
	}
	var token struct {
		Access  string `json:"access_token"`
		Refresh string `json:"refresh_token"`
		Scope   string `json:"scope"`
	}
	if err = json.Unmarshal(tokenReply.Body.Bytes(), &token); err != nil || token.Access == "" || token.Refresh == "" || token.Scope != "atproto transition:generic" {
		t.Fatalf("token: %+v %v", token, err)
	}
	accessToken := token.Access
	rs, err := server.CurrentNonce(context.Background(), ResourceServer)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := server.VerifyResource(context.Background(), signedDPoP(t, key, rs, "rs-first", "GET", "https://pds.example.com/xrpc/com.atproto.repo.getRecord", now.Unix(), token.Access, nil), "GET", "https://pds.example.com/xrpc/com.atproto.repo.getRecord", []byte(token.Access))
	if err != nil || verified.Subject != "did:web:alice.example.com" {
		t.Fatalf("resource: %+v %v", verified, err)
	}
	if _, err = server.ResolveGrant(context.Background(), verified.Reference); err != nil {
		t.Fatalf("live policy: %v", err)
	}
	refresh := url.Values{"client_id": {clientID}, "grant_type": {"refresh_token"}, "refresh_token": {token.Refresh}}
	rotated := request("POST", "/oauth/token", refresh, signed("refresh", "/oauth/token"), "")
	if rotated.Code != 200 {
		t.Fatalf("refresh %d: %s", rotated.Code, rotated.Body.String())
	}
	if err = json.Unmarshal(rotated.Body.Bytes(), &token); err != nil || token.Access == "" || token.Access == accessToken {
		t.Fatalf("rotated token: %+v %v", token, err)
	}
	rs, err = server.CurrentNonce(context.Background(), ResourceServer)
	if err != nil {
		t.Fatal(err)
	}
	rotatedVerified, err := server.VerifyResource(context.Background(), signedDPoP(t, key, rs, "rs-rotated", "GET", "https://pds.example.com/xrpc/com.atproto.repo.getRecord", now.Unix(), token.Access, nil), "GET", "https://pds.example.com/xrpc/com.atproto.repo.getRecord", []byte(token.Access))
	if err != nil {
		t.Fatal(err)
	}
	replay := request("POST", "/oauth/token", refresh, signed("refresh-replay", "/oauth/token"), "")
	if replay.Code == 200 {
		t.Fatal("old refresh token replay accepted")
	}
	if _, err = server.ResolveGrant(context.Background(), rotatedVerified.Reference); err == nil {
		t.Fatal("rotated access remains live after refresh replay")
	}
	if err = server.Reset(context.Background()); err != nil {
		t.Fatal(err)
	}
	if _, err = server.ResolveGrant(context.Background(), rotatedVerified.Reference); err == nil {
		t.Fatal("grant survived reset")
	}
}
