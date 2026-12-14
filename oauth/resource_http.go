package oauth

import (
	"errors"
	"net/http"
	"strings"

	"go.lumeweb.com/hearth/core"
	pdshttp "go.lumeweb.com/hearth/transport/http"
)

// ResourceAuthorizer admits DPoP only; it never falls back to Bearer. A
// separate legacy authenticator may be composed by the host.
type ResourceAuthorizer struct{ Server *Server }

func (a ResourceAuthorizer) Authenticate(w http.ResponseWriter, r *http.Request, requireGeneric bool) (core.Principal, error) {
	if w == nil || r == nil || a.Server == nil || a.Server.proof == nil {
		return core.Principal{}, &pdshttp.AuthorizationChallenge{Status: 503, Cause: ErrCorrupt}
	}
	nonce, err := a.Server.CurrentNonce(r.Context(), ResourceServer)
	if err != nil {
		return core.Principal{}, &pdshttp.AuthorizationChallenge{Status: 503, Cause: err}
	}
	failure := func(code string, status int, cause error) (core.Principal, error) {
		return core.Principal{}, &pdshttp.AuthorizationChallenge{Status: status, Nonce: nonce, WWWAuthenticate: `DPoP error="` + code + `"`, Cause: cause}
	}
	auth, proofs := r.Header.Values("Authorization"), r.Header.Values("DPoP")
	if len(auth) != 1 || len(proofs) != 1 || len(auth[0]) > 256 || len(proofs[0]) > 8192 {
		return failure("invalid_token", 401, ErrInvalidToken)
	}
	parts := strings.Fields(auth[0])
	if len(parts) != 2 || !strings.EqualFold(parts[0], "DPoP") {
		return failure("invalid_token", 401, ErrInvalidToken)
	}
	target := a.Server.proof.config.Issuer + r.URL.EscapedPath()
	grant, err := a.Server.VerifyResource(r.Context(), proofs[0], r.Method, target, []byte(parts[1]))
	fresh, nonceErr := a.Server.CurrentNonce(r.Context(), ResourceServer)
	if nonceErr != nil {
		return core.Principal{}, &pdshttp.AuthorizationChallenge{Status: 503, Cause: nonceErr}
	}
	nonce = fresh
	if err != nil {
		switch {
		case errors.Is(err, ErrNonce):
			return failure("use_dpop_nonce", 401, err)
		case errors.Is(err, ErrInvalidToken), errors.Is(err, ErrInvalidProof), errors.Is(err, ErrReplay):
			return failure("invalid_token", 401, err)
		default:
			return core.Principal{}, &pdshttp.AuthorizationChallenge{Status: 503, Cause: err}
		}
	}
	if requireGeneric && grant.Scope != "atproto transition:generic" {
		return failure("insufficient_scope", 403, core.ErrDenied)
	}
	w.Header().Set("DPoP-Nonce", nonce)
	return core.Principal{Subject: grant.Subject, Proof: grant.Reference}, nil
}
