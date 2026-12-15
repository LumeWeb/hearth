package oauth

import (
	"context"
	"crypto/ecdsa"
	"encoding/json"
	"slices"
	"strings"
)

// DocumentFetcher is supplied by the host; only the host may perform verified
// TLS/public-address fetching. Failed fetches cannot silently use cached keys.
type DocumentFetcher interface {
	Fetch(context.Context, string) ([]byte, error)
}
type assertionKey struct {
	ID, JKT string
	Public  *ecdsa.PublicKey
}
type clientMetadata struct {
	ID, Method, Scope, Application string
	Refresh, Virtual               bool
	Redirects                      []string
	Keys                           []assertionKey
}

func metadataString(m map[string]json.RawMessage, name string, required bool) (string, error) {
	raw := m[name]
	if len(raw) == 0 && !required {
		return "", nil
	}
	return stringField(m, name)
}

type Server struct {
	proof         *ProofAuthority
	documents     DocumentFetcher
	authenticate  OwnerAuthenticator
	handle        string
	renderBrowser BrowserRenderer
}

func (s *Server) document(ctx context.Context, uri string) ([]byte, error) {
	if s == nil || s.documents == nil {
		return nil, ErrCorrupt
	}
	b, err := s.documents.Fetch(ctx, uri)
	if err != nil {
		return nil, err
	}
	if len(b) == 0 || len(b) > 32768 {
		return nil, ErrCapacity
	}
	return b, nil
}
func (s *Server) client(ctx context.Context, id string) (clientMetadata, error) {
	c := clientMetadata{ID: id}
	if len(id) == 0 || len(id) > 1024 {
		return c, ErrInvalidProof
	}
	if strings.HasPrefix(id, "http://") {
		scope, redirects, ok := virtualClient(id)
		if !ok {
			return c, ErrInvalidProof
		}
		c.Scope = scope
		c.Redirects = redirects
		c.Method = "none"
		c.Application = "native"
		c.Refresh = true
		c.Virtual = true
		return c, nil
	}
	if !httpsDocumentURL(id, true) {
		return c, ErrInvalidProof
	}
	raw, err := s.document(ctx, id)
	if err != nil {
		return c, err
	}
	m, err := parseJSONObject(raw)
	if err != nil {
		return c, err
	}
	received, err := metadataString(m, "client_id", true)
	if err != nil || received != id {
		return c, ErrInvalidProof
	}
	c.Method = "none"
	if _, found := m["token_endpoint_auth_method"]; found {
		c.Method, err = metadataString(m, "token_endpoint_auth_method", true)
	}
	if err != nil || (c.Method != "none" && c.Method != "private_key_jwt") {
		return c, ErrInvalidProof
	}
	c.Scope, err = metadataString(m, "scope", true)
	if err != nil || len(c.Scope) > 1024 || !slices.Contains(strings.Fields(c.Scope), "atproto") {
		return c, ErrInvalidProof
	}
	var bound bool
	if json.Unmarshal(m["dpop_bound_access_tokens"], &bound) != nil || !bound {
		return c, ErrInvalidProof
	}
	var grants, responses []string
	if json.Unmarshal(m["grant_types"], &grants) != nil || !slices.Contains(grants, "authorization_code") || json.Unmarshal(m["response_types"], &responses) != nil || !slices.Contains(responses, "code") {
		return c, ErrInvalidProof
	}
	c.Refresh = slices.Contains(grants, "refresh_token")
	c.Application = "web"
	if _, found := m["application_type"]; found {
		c.Application, err = metadataString(m, "application_type", true)
	}
	if err != nil || (c.Application != "native" && c.Application != "web") {
		return c, ErrInvalidProof
	}
	if raw, found := m["token_endpoint_auth_signing_alg"]; found {
		var alg string
		if json.Unmarshal(raw, &alg) != nil || alg != "ES256" {
			return c, ErrInvalidProof
		}
	}
	if json.Unmarshal(m["redirect_uris"], &c.Redirects) != nil || len(c.Redirects) == 0 || len(c.Redirects) > 8 {
		return c, ErrInvalidProof
	}
	for _, r := range c.Redirects {
		if !validRedirect(id, c.Application, r) {
			return c, ErrInvalidProof
		}
	}
	if c.Method == "none" {
		if _, found := m["jwks"]; found {
			return c, ErrInvalidProof
		}
		return c, nil
	}
	inline, hasInline := m["jwks"]
	uri, hasURI := m["jwks_uri"]
	if hasInline == hasURI {
		return c, ErrInvalidProof
	}
	if hasURI {
		var target string
		if json.Unmarshal(uri, &target) != nil || !httpsDocumentURL(target, false) {
			return c, ErrInvalidProof
		}
		inline, err = s.document(ctx, target)
		if err != nil {
			return c, err
		}
	}
	jwks, err := parseJSONObject(inline)
	if err != nil {
		return c, err
	}
	var keys []json.RawMessage
	if len(jwks["keys"]) == 0 || jwks["keys"][0] != '[' || json.Unmarshal(jwks["keys"], &keys) != nil || len(keys) > 8 {
		return c, ErrInvalidProof
	}
	seen := map[string]bool{}
	for _, raw := range keys {
		m, err := parseJSONObject(raw)
		if err != nil {
			return c, err
		}
		kid, err := metadataString(m, "kid", false)
		if err != nil || len(kid) > 128 || kid != "" && seen[kid] {
			return c, ErrInvalidProof
		}
		seen[kid] = true
		kty, _ := metadataString(m, "kty", false)
		crv, _ := metadataString(m, "crv", false)
		if kty != "EC" || crv != "P-256" {
			continue
		}
		if kid == "" {
			return c, ErrInvalidProof
		}
		for _, bad := range []string{"d", "jku", "x5u"} {
			if _, found := m[bad]; found {
				return c, ErrInvalidProof
			}
		}
		for field, expected := range map[string]string{"alg": "ES256", "use": "sig"} {
			if _, found := m[field]; found {
				value, err := metadataString(m, field, true)
				if err != nil || value != expected {
					return c, ErrInvalidProof
				}
			}
		}
		public, jkt, err := parseKeyForMetadata(m)
		if err != nil {
			return c, err
		}
		c.Keys = append(c.Keys, assertionKey{ID: kid, JKT: jkt, Public: public})
	}
	return c, nil
}
func parseKeyForMetadata(m map[string]json.RawMessage) (*ecdsa.PublicKey, string, error) {
	jwk := map[string]json.RawMessage{}
	for _, name := range []string{"kty", "crv", "x", "y"} {
		jwk[name] = m[name]
	}
	raw, err := json.Marshal(jwk)
	if err != nil {
		return nil, "", err
	}
	return parseKey(raw)
}
