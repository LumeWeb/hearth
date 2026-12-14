package oauth

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDefaultBrowserRendererSessions(t *testing.T) {
	w := httptest.NewRecorder()
	DefaultBrowserRenderer(w, nil, BrowserPage{
		Kind:   BrowserPageSessions,
		Actor:  "did:web:alice.example.com",
		Action: "/oauth/sessions",
		CSRF:   "fixture-csrf-value",
		Sessions: []BrowserSession{{
			ID:       "fixture-session-id",
			ClientID: "https://client.example",
			Scope:    "atproto",
		}},
	})
	body := w.Body.String()
	for _, want := range []string{"Active sessions", "https://client.example", "atproto", "fixture-session-id", "fixture-csrf-value", "Revoke all"} {
		if !strings.Contains(body, want) {
			t.Fatalf("missing %q in %s", want, body)
		}
	}
}

func TestDefaultBrowserRendererUnknownKind(t *testing.T) {
	w := httptest.NewRecorder()
	DefaultBrowserRenderer(w, nil, BrowserPage{Kind: "unknown"})
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
}
