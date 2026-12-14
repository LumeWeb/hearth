package http

import (
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/appview"
	"go.lumeweb.com/hearth/core"
	"go.lumeweb.com/hearth/migrationidentity"
)

type AppViewHandler struct {
	service      *appview.AppViewService
	authenticate ResourceAuthenticator
}

func NewAppViewHandler(service *appview.AppViewService, authenticate ResourceAuthenticator) (*AppViewHandler, error) {
	if service == nil || authenticate == nil {
		return nil, core.ErrInvalid
	}
	return &AppViewHandler{service, authenticate}, nil
}
func (h *AppViewHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h == nil {
		respondError(w, core.ErrInvalid)
		return
	}
	if !strings.HasPrefix(r.URL.Path, "/xrpc/app.bsky.") {
		http.NotFound(w, r)
		return
	}
	if !requireMethod(w, r, "GET") {
		return
	}
	method, err := syntax.ParseNSID(strings.TrimPrefix(r.URL.Path, "/xrpc/"))
	if err != nil {
		respondError(w, core.ErrInvalid)
		return
	}
	p, err := h.authenticate(w, r)
	if err != nil {
		respondError(w, err)
		return
	}
	answer, err := h.service.Get(r.Context(), p, method, r.URL.RawQuery, r.Header.Values("Atproto-Proxy"), r.Header.Get("Atproto-Accept-Labelers"), r.Header.Get("Accept-Language"))
	if err != nil {
		if errors.Is(err, appview.ErrUpstream) {
			respondJSON(w, 503, map[string]string{"error": "UpstreamFailure"})
		} else {
			respondError(w, err)
		}
		return
	}
	if answer.ContentLabelers != "" {
		w.Header().Set("Atproto-Content-Labelers", answer.ContentLabelers)
	}
	if answer.RepoRev != "" {
		w.Header().Set("Atproto-Repo-Rev", answer.RepoRev)
	}
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(answer.Status)
	if n, err := w.Write(answer.Body); err != nil || n != len(answer.Body) {
		panic(http.ErrAbortHandler)
	}
}

type ServiceAuthHandler struct {
	issuer *core.MigrationServiceAuth
	auth   func(*http.Request) (core.Principal, error)
}

func NewServiceAuthHandler(issuer *core.MigrationServiceAuth, auth func(*http.Request) (core.Principal, error)) (*ServiceAuthHandler, error) {
	if issuer == nil || auth == nil {
		return nil, core.ErrInvalid
	}
	return &ServiceAuthHandler{issuer, auth}, nil
}
func (h *ServiceAuthHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h == nil {
		respondError(w, core.ErrInvalid)
		return
	}
	if r.URL.Path != "/xrpc/com.atproto.server.getServiceAuth" {
		http.NotFound(w, r)
		return
	}
	if !requireMethod(w, r, "GET") {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		respondError(w, core.ErrInvalid)
		return
	}
	for k, values := range q {
		if k != "aud" && k != "lxm" && k != "exp" || len(values) != 1 || values[0] == "" {
			respondError(w, core.ErrInvalid)
			return
		}
	}
	aud := q.Get("aud")
	if !core.ValidServiceAudience(aud) {
		respondError(w, core.ErrInvalid)
		return
	}
	method, err := syntax.ParseNSID(q.Get("lxm"))
	if err != nil {
		respondError(w, core.ErrInvalid)
		return
	}
	var exp int64
	if q.Has("exp") {
		exp, err = strconv.ParseInt(q.Get("exp"), 10, 64)
		if err != nil || exp <= 0 {
			respondError(w, core.ErrInvalid)
			return
		}
	}
	p, err := h.auth(r)
	if err != nil {
		respondError(w, err)
		return
	}
	token, err := h.issuer.Issue(r.Context(), p, aud, method, exp)
	if err != nil {
		respondRecordError(w, err)
		return
	}
	respondJSON(w, 200, map[string]string{"token": token})
}

type MigrationIdentityHandler struct {
	service *migrationidentity.MigrationIdentityService
	auth    func(*http.Request) (core.Principal, error)
}

func NewMigrationIdentityHandler(service *migrationidentity.MigrationIdentityService, auth func(*http.Request) (core.Principal, error)) (*MigrationIdentityHandler, error) {
	if service == nil || auth == nil {
		return nil, core.ErrInvalid
	}
	return &MigrationIdentityHandler{service, auth}, nil
}
func (h *MigrationIdentityHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h == nil {
		respondError(w, core.ErrInvalid)
		return
	}
	switch r.URL.Path {
	case "/xrpc/com.atproto.server.reserveSigningKey":
		if !requireMethod(w, r, "POST") {
			return
		}
		if r.URL.RawQuery != "" {
			respondError(w, core.ErrInvalid)
			return
		}
		var in struct {
			DID string `json:"did"`
		}
		if err := decodeRequest(w, r, &in); err != nil {
			respondError(w, err)
			return
		}
		var did syntax.DID
		if in.DID != "" {
			var err error
			did, err = syntax.ParseDID(in.DID)
			if err != nil {
				respondError(w, core.ErrInvalid)
				return
			}
		}
		key, err := h.service.ReserveSigningKey(r.Context(), did)
		if err != nil {
			respondRecordError(w, err)
			return
		}
		respondJSON(w, 200, map[string]string{"signingKey": key})
	case "/xrpc/com.atproto.identity.getRecommendedDidCredentials":
		if !requireMethod(w, r, "GET") {
			return
		}
		if r.URL.RawQuery != "" {
			respondError(w, core.ErrInvalid)
			return
		}
		owner, err := h.auth(r)
		if err != nil {
			respondError(w, err)
			return
		}
		result, err := h.service.Recommended(r.Context(), owner)
		if err != nil {
			respondRecordError(w, err)
			return
		}
		respondJSON(w, 200, result)
	default:
		http.NotFound(w, r)
	}
}
