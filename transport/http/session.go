package http

import (
	"net/http"
	"strings"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/core"
	"go.lumeweb.com/hearth/legacyauth"
)

type SessionHandler struct {
	actor       syntax.DID
	handle      string
	credentials *legacyauth.Authority
	lifecycle   core.ActorLifecycle
}

func NewSessionHandler(actor syntax.DID, handle string, credentials *legacyauth.Authority, lifecycle core.ActorLifecycle) (*SessionHandler, error) {
	_, err := syntax.ParseDID(actor.String())
	h, e := syntax.ParseHandle(handle)
	if err != nil || e != nil || h.String() != handle || credentials == nil || lifecycle == nil {
		return nil, core.ErrInvalid
	}
	bound, alias := credentials.Actor()
	if bound != actor || alias != handle {
		return nil, core.ErrInvalid
	}
	return &SessionHandler{actor: actor, handle: handle, credentials: credentials, lifecycle: lifecycle}, nil
}
func bearer(r *http.Request) (string, error) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return "", legacyauth.ErrAuthentication
	}
	parts := strings.Fields(values[0])
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || len(parts[1]) > 4096 {
		return "", legacyauth.ErrAuthentication
	}
	return parts[1], nil
}
func (h *SessionHandler) Authenticate(r *http.Request) (core.Principal, error) {
	if h == nil {
		return core.Principal{}, core.ErrInvalid
	}
	raw, err := bearer(r)
	if err != nil {
		return core.Principal{}, err
	}
	access, err := h.credentials.Verify(r.Context(), raw, legacyauth.AccessUse)
	if err != nil {
		return core.Principal{}, err
	}
	return core.Principal{Subject: h.actor, Proof: string(access.Reference)}, nil
}
func (h *SessionHandler) AuthenticateResource(_ http.ResponseWriter, r *http.Request) (core.Principal, error) {
	return h.Authenticate(r)
}

type sessionResponse struct {
	DID        string `json:"did"`
	Handle     string `json:"handle"`
	Active     bool   `json:"active"`
	AccessJWT  string `json:"accessJwt,omitempty"`
	RefreshJWT string `json:"refreshJwt,omitempty"`
}

func (h *SessionHandler) active(r *http.Request) (bool, error) {
	phase, err := h.lifecycle.Status(r.Context())
	return phase == core.AccountActive, err
}
func (h *SessionHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h == nil {
		respondError(w, core.ErrInvalid)
		return
	}
	path := r.URL.Path
	method := "POST"
	switch path {
	case "/xrpc/com.atproto.server.createSession", "/xrpc/com.atproto.server.refreshSession", "/xrpc/com.atproto.server.deleteSession":
	case "/xrpc/com.atproto.server.getSession":
		method = "GET"
	default:
		http.NotFound(w, r)
		return
	}
	if !requireMethod(w, r, method) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	var pair legacyauth.TokenPair
	var err error
	switch path {
	case "/xrpc/com.atproto.server.createSession":
		var input struct {
			Identifier string `json:"identifier"`
			Password   string `json:"password"`
		}
		if err = decodeRequest(w, r, &input); err == nil {
			pair, err = h.credentials.Login(r.Context(), input.Identifier, input.Password)
		}
	case "/xrpc/com.atproto.server.getSession":
		_, err = h.Authenticate(r)
	case "/xrpc/com.atproto.server.refreshSession":
		var raw string
		raw, err = bearer(r)
		if err == nil {
			pair, err = h.credentials.Refresh(r.Context(), raw)
		}
	case "/xrpc/com.atproto.server.deleteSession":
		var raw string
		raw, err = bearer(r)
		if err == nil {
			err = h.credentials.RevokeSession(r.Context(), raw)
		}
		if err == nil {
			w.WriteHeader(200)
			return
		}
	}
	if err != nil {
		respondError(w, err)
		return
	}
	active, err := h.active(r)
	if err != nil {
		respondError(w, err)
		return
	}
	respondJSON(w, 200, sessionResponse{DID: h.actor.String(), Handle: h.handle, Active: active, AccessJWT: pair.AccessJWT, RefreshJWT: pair.RefreshJWT})
}
