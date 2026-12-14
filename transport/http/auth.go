// Package http provides mountable protocol adapters. The embedding owns TLS,
// actor identity, storage and per-request lifecycle.
package http

import (
	"encoding/json"
	"errors"
	"net/http"

	"go.lumeweb.com/hearth/core"
	"go.lumeweb.com/hearth/legacyauth"
)

// ResourceAuthenticator returns only a reference; domain services recheck it.
type ResourceAuthenticator func(http.ResponseWriter, *http.Request) (core.Principal, error)

// AuthorizationChallenge carries a nonce already committed in its own OAuth
// authority. A handler must not fabricate it after a failed transition.
type AuthorizationChallenge struct {
	Status                 int
	Nonce, WWWAuthenticate string
	Cause                  error
}

func (e *AuthorizationChallenge) Error() string { return "authorization challenge" }
func (e *AuthorizationChallenge) Unwrap() error { return e.Cause }
func respondJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func respondError(w http.ResponseWriter, err error) {
	var challenge *AuthorizationChallenge
	if errors.As(err, &challenge) {
		switch challenge.Status {
		case http.StatusUnauthorized, http.StatusForbidden, http.StatusServiceUnavailable:
			if challenge.Nonce != "" {
				w.Header().Set("DPoP-Nonce", challenge.Nonce)
			}
			if challenge.WWWAuthenticate != "" {
				w.Header().Set("WWW-Authenticate", challenge.WWWAuthenticate)
			}
			code := "AuthRequired"
			if challenge.Status == 403 {
				code = "Forbidden"
			}
			if challenge.Status == 503 {
				code = "ServiceUnavailable"
			}
			respondJSON(w, challenge.Status, map[string]string{"error": code})
			return
		default:
			respondJSON(w, 500, map[string]string{"error": "InternalServerError"})
			return
		}
	}
	status, code := 500, "InternalServerError"
	switch {
	case errors.Is(err, legacyauth.ErrAuthentication):
		status, code = 401, "AuthRequired"
	case errors.Is(err, legacyauth.ErrDenied), errors.Is(err, core.ErrDenied):
		status, code = 403, "Forbidden"
	case errors.Is(err, legacyauth.ErrRateLimited), errors.Is(err, legacyauth.ErrCapacity):
		status, code = 429, "RateLimitExceeded"
	case errors.Is(err, legacyauth.ErrInvalid), errors.Is(err, core.ErrInvalid):
		status, code = 400, "InvalidRequest"
	case errors.Is(err, core.ErrConflict):
		status, code = 400, "InvalidSwap"
	case errors.Is(err, core.ErrTooLarge):
		status, code = 413, "TooLarge"
	case errors.Is(err, legacyauth.ErrUnsupported):
		status, code = 400, "Unsupported"
	case errors.Is(err, core.ErrNotFound):
		status, code = 404, "AccountNotFound"
	}
	respondJSON(w, status, map[string]string{"error": code})
}
