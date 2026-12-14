package appview

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	hearth "go.lumeweb.com/hearth/core"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
)

type appViewSigner struct{ key atcrypto.PrivateKey }

func (s appViewSigner) PublicKey(context.Context) (atcrypto.PublicKey, error) {
	return s.key.PublicKey()
}
func (s appViewSigner) Sign(_ context.Context, raw []byte) ([]byte, error) {
	return s.key.HashAndSign(raw)
}

type appViewGrant struct {
	allow  bool
	checks int
}

func (g *appViewGrant) AuthorizeWrite(context.Context, hearth.Principal, syntax.DID) error {
	g.checks++
	if !g.allow {
		return hearth.ErrDenied
	}
	return nil
}

type appViewRequest func(*http.Request) (*http.Response, error)

func (f appViewRequest) Do(req *http.Request) (*http.Response, error) { return f(req) }

type revokingAppViewSigner struct {
	signer hearth.Signer
	revoke func()
}

func (s revokingAppViewSigner) PublicKey(ctx context.Context) (atcrypto.PublicKey, error) {
	return s.signer.PublicKey(ctx)
}
func (s revokingAppViewSigner) Sign(ctx context.Context, raw []byte) ([]byte, error) {
	signed, err := s.signer.Sign(ctx, raw)
	s.revoke()
	return signed, err
}

func TestAppViewOnlyForwardsBoundedGetWithFreshServiceProof(t *testing.T) {
	ctx := context.Background()
	key, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	signer := appViewSigner{key: key}
	grant := &appViewGrant{allow: true}
	calls := 0
	client := appViewRequest(func(req *http.Request) (*http.Response, error) {
		calls++
		if req.Method != http.MethodGet || req.URL.String() != "https://appview.example.com/xrpc/app.bsky.feed.getTimeline?limit=10" || req.Header.Get("Cookie") != "" || req.Header.Get("DPoP") != "" || req.Header.Get("Atproto-Accept-Labelers") != "did:plc:labeler" {
			t.Fatalf("unsafe forwarded request: %s %+v", req.URL, req.Header)
		}
		raw := strings.TrimPrefix(req.Header.Get("Authorization"), "Bearer ")
		parts := strings.Split(raw, ".")
		if len(parts) != 3 {
			t.Fatal("service-auth missing")
		}
		payload, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			t.Fatal(err)
		}
		var claims struct {
			Audience string `json:"aud"`
			Method   string `json:"lxm"`
		}
		if err = json.Unmarshal(payload, &claims); err != nil || claims.Audience != "did:web:appview.example.com" || claims.Method != "app.bsky.feed.getTimeline" {
			t.Fatalf("wrong scoped proof: %+v %v", claims, err)
		}
		return &http.Response{StatusCode: 200, Body: io.NopCloser(strings.NewReader(`{"feed":[]}`)), Header: http.Header{"Atproto-Repo-Rev": []string{"3jqfcqzm3fo2j"}}}, nil
	})
	proxy, err := NewAppViewService("did:web:alice.example.com", "did:web:appview.example.com", "https://appview.example.com", signer, grant, client)
	if err != nil {
		t.Fatal(err)
	}
	owner := hearth.Principal{Subject: "did:web:alice.example.com", Proof: "live-owner"}
	reply, err := proxy.Get(ctx, owner, "app.bsky.feed.getTimeline", "limit=10", nil, "did:plc:labeler", "en-US")
	if err != nil || reply.Status != 200 || string(reply.Body) != `{"feed":[]}` || reply.RepoRev != "3jqfcqzm3fo2j" || calls != 1 || grant.checks != 2 {
		t.Fatalf("forward result: %+v %v calls=%d grants=%d", reply, err, calls, grant.checks)
	}
	if _, err = proxy.Get(ctx, owner, "com.atproto.repo.getRecord", "", nil, "", ""); !errors.Is(err, hearth.ErrDenied) {
		t.Fatalf("foreign method proxied: %v", err)
	}
	if _, err = proxy.Get(ctx, owner, "app.bsky.feed.getTimeline", "", []string{"wrong"}, "", ""); !errors.Is(err, hearth.ErrDenied) {
		t.Fatalf("foreign audience proxied: %v", err)
	}
	if _, err = proxy.Get(ctx, owner, "app.bsky.feed.getTimeline", "bad=%GG", nil, "", ""); !errors.Is(err, hearth.ErrInvalid) {
		t.Fatalf("invalid query proxied: %v", err)
	}
	grant.allow = false
	if _, err = proxy.Get(ctx, owner, "app.bsky.feed.getTimeline", "", nil, "", ""); !errors.Is(err, hearth.ErrDenied) || calls != 1 {
		t.Fatalf("revoked session forwarded: %v %d", err, calls)
	}
	grant.allow = true
	renewing, err := NewAppViewService("did:web:alice.example.com", "did:web:appview.example.com", "https://appview.example.com", revokingAppViewSigner{signer: signer, revoke: func() { grant.allow = false }}, grant, client)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = renewing.Get(ctx, owner, "app.bsky.feed.getTimeline", "", nil, "", ""); !errors.Is(err, hearth.ErrDenied) || calls != 1 {
		t.Fatalf("revoked during signing forwarded: %v %d", err, calls)
	}
}
