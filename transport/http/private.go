package http

import (
	"encoding/json"
	"io"
	"net/http"

	"go.lumeweb.com/hearth/core"
	"go.lumeweb.com/hearth/legacyauth"
	"go.lumeweb.com/hearth/preferences"
)

type PreferencesHandler struct {
	service *preferences.Preferences
	auth    ResourceAuthenticator
}

func NewPreferencesHandler(service *preferences.Preferences, auth ResourceAuthenticator) (*PreferencesHandler, error) {
	if service == nil || auth == nil {
		return nil, core.ErrInvalid
	}
	return &PreferencesHandler{service, auth}, nil
}
func (h *PreferencesHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h == nil {
		respondError(w, core.ErrInvalid)
		return
	}
	method := "GET"
	switch r.URL.Path {
	case "/xrpc/app.bsky.actor.getPreferences":
	case "/xrpc/app.bsky.actor.putPreferences":
		method = "POST"
	default:
		http.NotFound(w, r)
		return
	}
	if !requireMethod(w, r, method) {
		return
	}
	p, err := h.auth(w, r)
	if err != nil {
		respondError(w, err)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if method == "GET" {
		if r.URL.RawQuery != "" {
			respondError(w, core.ErrInvalid)
			return
		}
		items, err := h.service.Load(r.Context(), p)
		if err != nil {
			respondRecordError(w, err)
			return
		}
		respondJSON(w, 200, struct {
			Preferences []json.RawMessage `json:"preferences"`
		}{items})
		return
	}
	var in struct {
		Preferences []json.RawMessage `json:"preferences"`
	}
	if err = decodeBoundedRequest(w, r, &in, preferences.MaxPreferenceBytes+1024); err != nil {
		respondError(w, err)
		return
	}
	if err = h.service.Replace(r.Context(), p, in.Preferences); err != nil {
		respondRecordError(w, err)
		return
	}
	w.WriteHeader(200)
}

type AppPasswordHandler struct{ sessions *SessionHandler }

func NewAppPasswordHandler(sessions *SessionHandler) (*AppPasswordHandler, error) {
	if sessions == nil {
		return nil, core.ErrInvalid
	}
	return &AppPasswordHandler{sessions}, nil
}
func (h *AppPasswordHandler) owner(r *http.Request) (legacyauth.Reference, error) {
	p, err := h.sessions.Authenticate(r)
	if err != nil {
		return "", err
	}
	phase, err := h.sessions.lifecycle.Status(r.Context())
	if err != nil {
		return "", err
	}
	if phase != core.AccountActive {
		return "", core.ErrDenied
	}
	ref := legacyauth.Reference(p.Proof)
	if err = h.sessions.credentials.AuthorizeReference(r.Context(), ref, legacyauth.NeedOwnerSession); err != nil {
		return "", err
	}
	return ref, nil
}
func (h *AppPasswordHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.sessions == nil {
		respondError(w, core.ErrInvalid)
		return
	}
	method := "POST"
	switch r.URL.Path {
	case "/xrpc/com.atproto.server.createAppPassword", "/xrpc/com.atproto.server.revokeAppPassword":
	case "/xrpc/com.atproto.server.listAppPasswords":
		method = "GET"
	default:
		http.NotFound(w, r)
		return
	}
	if !requireMethod(w, r, method) {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	ref, err := h.owner(r)
	if err != nil {
		respondError(w, err)
		return
	}
	switch r.URL.Path {
	case "/xrpc/com.atproto.server.createAppPassword":
		var in struct {
			Name       string `json:"name"`
			Privileged bool   `json:"privileged"`
		}
		if err = decodeRequest(w, r, &in); err != nil {
			break
		}
		var issued legacyauth.AppPassword
		issued, err = h.sessions.credentials.CreateApp(r.Context(), ref, in.Name, in.Privileged)
		if err == nil {
			respondJSON(w, 200, issued)
		}
	case "/xrpc/com.atproto.server.listAppPasswords":
		if r.URL.RawQuery != "" {
			err = core.ErrInvalid
			break
		}
		var apps []legacyauth.AppDescriptor
		apps, err = h.sessions.credentials.ListApps(r.Context(), ref)
		if err == nil {
			respondJSON(w, 200, struct {
				Passwords []legacyauth.AppDescriptor `json:"passwords"`
			}{apps})
		}
	case "/xrpc/com.atproto.server.revokeAppPassword":
		var in struct {
			Name string `json:"name"`
		}
		if err = decodeRequest(w, r, &in); err != nil {
			break
		}
		err = h.sessions.credentials.RevokeApp(r.Context(), ref, in.Name)
		if err == nil {
			w.WriteHeader(200)
		}
	}
	if err != nil {
		respondError(w, err)
	}
}

type LifecycleHandler struct {
	service *core.LifecycleService
	auth    func(*http.Request) (core.Principal, error)
}

func NewLifecycleHandler(service *core.LifecycleService, auth func(*http.Request) (core.Principal, error)) (*LifecycleHandler, error) {
	if service == nil || auth == nil {
		return nil, core.ErrInvalid
	}
	return &LifecycleHandler{service, auth}, nil
}
func (h *LifecycleHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h == nil {
		respondError(w, core.ErrInvalid)
		return
	}
	path := r.URL.Path
	if path != "/xrpc/com.atproto.server.deactivateAccount" && path != "/xrpc/com.atproto.server.activateAccount" {
		http.NotFound(w, r)
		return
	}
	if !requireMethod(w, r, "POST") {
		return
	}
	p, err := h.auth(r)
	if err != nil {
		respondError(w, err)
		return
	}
	if path == "/xrpc/com.atproto.server.activateAccount" {
		if r.Body != nil {
			raw, e := io.ReadAll(io.LimitReader(r.Body, 1))
			if e != nil || len(raw) != 0 {
				respondError(w, core.ErrInvalid)
				return
			}
		}
		err = h.service.Reactivate(r.Context(), p)
	} else {
		var in struct {
			DeleteAfter string `json:"deleteAfter"`
		}
		if err = decodeRequest(w, r, &in); err != nil {
			respondError(w, err)
			return
		}
		if in.DeleteAfter != "" {
			respondJSON(w, 400, map[string]string{"error": "Unsupported"})
			return
		}
		err = h.service.Deactivate(r.Context(), p)
	}
	if err != nil {
		respondRecordError(w, err)
		return
	}
	respondJSON(w, 200, struct{}{})
}

type AccountStatusHandler struct {
	service *core.AccountStatusService
	auth    func(*http.Request) (core.Principal, error)
}

func NewAccountStatusHandler(service *core.AccountStatusService, auth func(*http.Request) (core.Principal, error)) (*AccountStatusHandler, error) {
	if service == nil || auth == nil {
		return nil, core.ErrInvalid
	}
	return &AccountStatusHandler{service, auth}, nil
}
func (h *AccountStatusHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h == nil || h.service == nil {
		respondError(w, core.ErrInvalid)
		return
	}
	if r.URL.Path != "/xrpc/com.atproto.server.checkAccountStatus" {
		http.NotFound(w, r)
		return
	}
	if !requireMethod(w, r, "GET") {
		return
	}
	if r.URL.RawQuery != "" {
		respondError(w, core.ErrInvalid)
		return
	}
	p, err := h.auth(r)
	if err != nil {
		respondError(w, err)
		return
	}
	status, err := h.service.Check(r.Context(), p)
	if err != nil {
		respondRecordError(w, err)
		return
	}
	respondJSON(w, 200, status)
}
