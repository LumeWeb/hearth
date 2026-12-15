package oauth

import (
	"context"
	"html/template"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/syntax"
)

func templateTestServer(t *testing.T, overrides *template.Template) *Server {
	t.Helper()
	a, _, _, _ := proofFixture(t)
	server, err := NewServer(ServerConfig{
		Proof:           a.config,
		Authenticate:    func(context.Context, string, string) (syntax.DID, error) { return "", ErrInvalidToken },
		Documents:       documentMap{},
		BrowserTemplate: overrides,
	})
	if err != nil {
		t.Fatal(err)
	}
	return server
}

func consentPage() BrowserPage {
	return BrowserPage{
		Kind:     BrowserPageConsent,
		Actor:    "did:web:alice.example.com",
		Action:   "/oauth/authorize",
		ClientID: "https://client.example",
		CSRF:     "fixture-csrf-value",
		Scope:    "atproto",
		Generic:  true,
	}
}

func TestBrowserTemplateOverridesPageFragment(t *testing.T) {
	overrides := template.Must(template.New("host").Funcs(template.FuncMap{"label": func() string { return "host" }}).Parse(`{{define "hearth/consent-form"}}<form method="post" action="{{.Action}}"><p>{{label}} form {{.ClientID}} {{.CSRF}}</p></form>{{end}}`))
	server := templateTestServer(t, overrides)
	w := httptest.NewRecorder()
	server.renderBrowser(w, httptest.NewRequest("GET", "https://pds.example.com/oauth/authorize", nil), consentPage())
	body := w.Body.String()
	for _, want := range []string{"host form https://client.example fixture-csrf-value", "Authentication-only", "OAuth authorization"} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in %s", want, body)
		}
	}
	if strings.Contains(body, "Approve") {
		t.Fatal("default consent form was not replaced")
	}
}

func TestBrowserTemplateOverridesPage(t *testing.T) {
	overrides := template.Must(template.New("host").Parse(`{{define "hearth/consent"}}<!doctype html><html><body>{{template "hearth/header" .}}<p>custom page</p>{{template "hearth/consent-form" .}}</body></html>{{end}}`))
	server := templateTestServer(t, overrides)
	w := httptest.NewRecorder()
	server.renderBrowser(w, httptest.NewRequest("GET", "https://pds.example.com/oauth/authorize", nil), consentPage())
	body := w.Body.String()
	for _, want := range []string{"custom page", "Account: did:web:alice.example.com", "Approve"} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in %s", want, body)
		}
	}
}

func TestBrowserTemplateDoesNotShareParseTrees(t *testing.T) {
	overrides := template.Must(template.New("host").Parse(`{{define "hearth/consent-form"}}<form method="post" action="{{.Action}}">{{.ClientID}}</form>{{end}}`))
	servers := []*Server{templateTestServer(t, overrides), templateTestServer(t, overrides)}
	for i, server := range servers {
		page := consentPage()
		page.ClientID = "https://client.example/?a=1&b=2"
		w := httptest.NewRecorder()
		server.renderBrowser(w, httptest.NewRequest("GET", "https://pds.example.com/oauth/authorize", nil), page)
		body := w.Body.String()
		if !strings.Contains(body, "a=1&amp;b=2") || strings.Contains(body, "&amp;amp;") {
			t.Fatalf("server %d escaped ClientID incorrectly: %s", i, body)
		}
	}
	w := httptest.NewRecorder()
	DefaultBrowserRenderer(w, nil, func() BrowserPage {
		page := consentPage()
		page.ClientID = "https://client.example/?a=1&b=2"
		return page
	}())
	if body := w.Body.String(); !strings.Contains(body, "a=1&amp;b=2") || strings.Contains(body, "&amp;amp;") {
		t.Fatalf("default renderer escaped ClientID incorrectly: %s", body)
	}
}
