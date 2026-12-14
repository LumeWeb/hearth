package http

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.lumeweb.com/hearth/core"
)

func TestBoundedJSONAndCommittedAuthorizationChallenge(t *testing.T) {
	type request struct {
		Record map[string]any `json:"record"`
	}
	for _, tc := range []struct {
		name, body string
		status     bool
	}{
		{"valid", `{"record":{"text":"safe"}}`, true},
		{"duplicate nested value", `{"record":{"text":"safe","text":"unsafe"}}`, false},
		{"unknown input", `{"record":{},"override":true}`, false},
		{"trailing object", `{"record":{}} {"record":{}}`, false},
		{"oversized", strings.Repeat("x", 512), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "https://pds.example.com/xrpc/com.atproto.repo.createRecord", strings.NewReader(tc.body))
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			var decoded request
			err := decodeBoundedRequest(w, r, &decoded, 256)
			if (err == nil) != tc.status {
				t.Fatalf("accepted=%t want=%t err=%v", err == nil, tc.status, err)
			}
		})
	}
	w := httptest.NewRecorder()
	respondError(w, &AuthorizationChallenge{Status: 401, Nonce: "committed-nonce", WWWAuthenticate: `DPoP error="use_dpop_nonce"`, Cause: core.ErrDenied})
	if w.Code != http.StatusUnauthorized || w.Header().Get("DPoP-Nonce") != "committed-nonce" || w.Header().Get("WWW-Authenticate") == "" {
		t.Fatalf("challenge: %d %+v", w.Code, w.Header())
	}
	if !errors.Is((&AuthorizationChallenge{Cause: core.ErrDenied}), core.ErrDenied) {
		t.Fatal("challenge obscured cause")
	}
}
