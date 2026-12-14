package oauth

import (
	"encoding/json"
	"errors"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"unicode/utf8"
)

func readForm(w http.ResponseWriter, r *http.Request) (url.Values, error) {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/x-www-form-urlencoded" || r.URL.RawQuery != "" {
		return nil, invalidRequest
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16384)
	if r.ParseForm() != nil || len(r.PostForm) > 24 {
		return nil, invalidRequest
	}
	for _, values := range r.PostForm {
		if len(values) != 1 || len(values[0]) > 8192 || !utf8.ValidString(values[0]) {
			return nil, invalidRequest
		}
	}
	return r.PostForm, nil
}
func jsonResponse(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func (s *Server) writeError(w http.ResponseWriter, r *http.Request, err error) {
	nonce, nonceErr := s.CurrentNonce(r.Context(), AuthorizationServer)
	if nonceErr != nil {
		w.Header().Del("DPoP-Nonce")
		err = nonceErr
	} else {
		w.Header().Set("DPoP-Nonce", nonce)
	}
	code := "invalid_dpop_proof"
	status := 400
	var protocol protocolError
	switch {
	case errors.As(err, &protocol):
		code = string(protocol)
		if protocol == invalidClient {
			status = 401
		}
	case errors.Is(err, ErrNonce):
		code = "use_dpop_nonce"
	case errors.Is(err, ErrInvalidToken):
		code = "invalid_grant"
	case errors.Is(err, ErrInvalidProof) || errors.Is(err, ErrReplay):
	default:
		status = 503
		code = "temporarily_unavailable"
	}
	jsonResponse(w, status, map[string]string{"error": code})
}
func (s *Server) discovery(w http.ResponseWriter, path string) {
	origin := s.proof.config.Issuer
	if path == "/.well-known/oauth-protected-resource" {
		jsonResponse(w, 200, map[string]any{"resource": origin, "authorization_servers": []string{origin}, "scopes_supported": []string{"atproto", "transition:generic"}, "bearer_methods_supported": []string{"header"}})
		return
	}
	jsonResponse(w, 200, map[string]any{"issuer": origin, "authorization_endpoint": origin + "/oauth/authorize", "pushed_authorization_request_endpoint": origin + "/oauth/par", "token_endpoint": origin + "/oauth/token", "revocation_endpoint": origin + "/oauth/revoke", "response_types_supported": []string{"code"}, "response_modes_supported": []string{"query", "fragment"}, "grant_types_supported": []string{"authorization_code", "refresh_token"}, "code_challenge_methods_supported": []string{"S256"}, "token_endpoint_auth_methods_supported": []string{"none", "private_key_jwt"}, "token_endpoint_auth_signing_alg_values_supported": []string{"ES256"}, "dpop_signing_alg_values_supported": []string{"ES256"}, "scopes_supported": []string{"atproto", "transition:generic"}, "authorization_response_iss_parameter_supported": true, "require_pushed_authorization_requests": true, "client_id_metadata_document_supported": true, "require_request_uri_registration": true})
}
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.proof == nil {
		http.Error(w, "unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Referrer-Policy", "same-origin")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", ownerContentSecurityPolicy)
	if r.Host != strings.TrimPrefix(s.proof.config.Issuer, "https://") || r.URL.EscapedPath() != r.URL.Path {
		http.Error(w, "invalid authority or path", http.StatusBadRequest)
		return
	}
	path := r.URL.Path
	api := path == "/oauth/par" || path == "/oauth/token" || path == "/oauth/revoke" || strings.HasPrefix(path, "/.well-known/oauth-")
	if api {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, DPoP")
		w.Header().Set("Access-Control-Expose-Headers", "DPoP-Nonce, WWW-Authenticate")
		if r.Method == "OPTIONS" {
			w.WriteHeader(204)
			return
		}
	}
	switch path {
	case "/.well-known/oauth-authorization-server", "/.well-known/oauth-protected-resource":
		if r.Method != "GET" {
			http.Error(w, "method", http.StatusMethodNotAllowed)
			return
		}
		s.discovery(w, path)
		return
	case "/oauth/authorize", "/oauth/sessions":
		s.browser(w, r)
		return
	case "/oauth/par", "/oauth/token", "/oauth/revoke":
	default:
		http.NotFound(w, r)
		return
	}
	nonce, err := s.CurrentNonce(r.Context(), AuthorizationServer)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	w.Header().Set("DPoP-Nonce", nonce)
	if r.Method != "POST" {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	form, err := readForm(w, r)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	if len(r.Header.Values("Authorization")) != 0 {
		s.writeError(w, r, invalidClient)
		return
	}
	proofs := r.Header.Values("DPoP")
	if len(proofs) != 1 {
		s.writeError(w, r, ErrNonce)
		return
	}
	p, err := s.proof.verify(proofs[0], "POST", s.proof.config.Issuer+path, nil, "", AuthorizationServer)
	if err != nil {
		s.writeError(w, r, err)
		return
	}
	client, err := s.authenticateClient(r.Context(), form, p)
	if err != nil {
		if errors.Is(err, ErrInvalidProof) || errors.Is(err, ErrReplay) {
			err = invalidClient
		}
		s.writeError(w, r, err)
		return
	}
	switch path {
	case "/oauth/par":
		uri, next, err := s.push(r.Context(), form, client, p)
		if err != nil {
			s.writeError(w, r, err)
			return
		}
		w.Header().Set("DPoP-Nonce", next)
		jsonResponse(w, 201, map[string]any{"request_uri": uri, "expires_in": 300})
	case "/oauth/token":
		result, err := s.redeem(r.Context(), form, client, p)
		if err != nil {
			s.writeError(w, r, err)
			return
		}
		w.Header().Set("DPoP-Nonce", result.Nonce)
		response := map[string]any{"access_token": result.Access, "token_type": "DPoP", "expires_in": result.ExpiresIn, "scope": result.Scope, "sub": s.proof.config.Actor.String()}
		if result.Refresh != "" {
			response["refresh_token"] = result.Refresh
		}
		jsonResponse(w, 200, response)
	case "/oauth/revoke":
		next, err := s.Revoke(r.Context(), form.Get("token"), client, p)
		if err != nil {
			s.writeError(w, r, err)
			return
		}
		w.Header().Set("DPoP-Nonce", next)
		w.WriteHeader(200)
	}
}
