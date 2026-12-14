package http

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/core"
	"go.lumeweb.com/hearth/hostidentity"
)

type IdentityLookup interface {
	hostidentity.HandleDirectory
	FetchDocument(context.Context, syntax.DID) ([]byte, error)
}
type DiscoveryRecords interface {
	Head(context.Context, core.Principal) (core.Head, error)
	Collections(context.Context, core.Principal) ([]syntax.NSID, error)
}

// DiscoveryHandler only reports the hosted actor after consulting independently
// published identity evidence. It cannot advertise an unverified local alias.
type DiscoveryHandler struct {
	claim    hostidentity.HostedIdentity
	service  syntax.DID
	records  DiscoveryRecords
	actor    core.ActorLifecycle
	identity IdentityLookup
}

func NewDiscoveryHandler(claim hostidentity.HostedIdentity, service syntax.DID, records DiscoveryRecords, actor core.ActorLifecycle, identity IdentityLookup) (*DiscoveryHandler, error) {
	if _, err := syntax.ParseDID(claim.DID.String()); err != nil {
		return nil, core.ErrInvalid
	}
	if _, err := syntax.ParseDID(service.String()); err != nil {
		return nil, core.ErrInvalid
	}
	handle, err := syntax.ParseHandle(claim.Handle.String())
	if err != nil || handle.Normalize() != claim.Handle || claim.Endpoint == "" || claim.RepoPublicKey == "" || records == nil || actor == nil || identity == nil {
		return nil, core.ErrInvalid
	}
	return &DiscoveryHandler{claim, service, records, actor, identity}, nil
}
func discoveryUnavailable(w http.ResponseWriter) {
	respondJSON(w, 503, map[string]string{"error": "InternalServerError"})
}
func (h *DiscoveryHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h == nil {
		respondError(w, core.ErrInvalid)
		return
	}
	path := r.URL.Path
	switch path {
	case "/xrpc/com.atproto.identity.resolveHandle", "/xrpc/com.atproto.repo.describeRepo", "/xrpc/com.atproto.sync.listRepos", "/xrpc/com.atproto.sync.getRepoStatus", "/xrpc/com.atproto.server.describeServer":
	default:
		http.NotFound(w, r)
		return
	}
	if !requireMethod(w, r, "GET") {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	switch path {
	case "/xrpc/com.atproto.identity.resolveHandle":
		h.resolve(w, r)
	case "/xrpc/com.atproto.repo.describeRepo":
		h.describe(w, r)
	case "/xrpc/com.atproto.sync.listRepos":
		h.list(w, r)
	case "/xrpc/com.atproto.sync.getRepoStatus":
		h.status(w, r)
	case "/xrpc/com.atproto.server.describeServer":
		if _, err := recordQuery(r, nil); err != nil {
			respondError(w, err)
			return
		}
		respondJSON(w, 200, struct {
			DID                  string   `json:"did"`
			AvailableUserDomains []string `json:"availableUserDomains"`
			InviteCodeRequired   bool     `json:"inviteCodeRequired"`
			BlobUploadLimit      int      `json:"blobUploadLimit"`
		}{h.service.String(), []string{}, true, core.MaxBlobUploadBytes})
	}
}
func (h *DiscoveryHandler) resolve(w http.ResponseWriter, r *http.Request) {
	q, err := recordQuery(r, []string{"handle"})
	if err != nil {
		respondError(w, err)
		return
	}
	handle, err := syntax.ParseHandle(q.Get("handle"))
	if err != nil {
		respondError(w, core.ErrInvalid)
		return
	}
	did, err := h.identity.ResolveHandle(r.Context(), handle.Normalize())
	if r.Context().Err() != nil {
		discoveryUnavailable(w)
		return
	}
	if errors.Is(err, core.ErrNotFound) {
		respondJSON(w, 400, map[string]string{"error": "HandleNotFound"})
		return
	}
	if err != nil {
		discoveryUnavailable(w)
		return
	}
	if _, err = syntax.ParseDID(did.String()); err != nil {
		discoveryUnavailable(w)
		return
	}
	respondJSON(w, 200, struct {
		DID syntax.DID `json:"did"`
	}{did})
}
func (h *DiscoveryHandler) describe(w http.ResponseWriter, r *http.Request) {
	q, err := recordQuery(r, []string{"repo"})
	if err != nil {
		respondError(w, err)
		return
	}
	id, err := syntax.ParseAtIdentifier(q.Get("repo"))
	if err != nil {
		respondError(w, core.ErrInvalid)
		return
	}
	if id.IsDID() && id.DID() != h.claim.DID || id.IsHandle() && id.Handle().Normalize() != h.claim.Handle {
		respondError(w, core.ErrDenied)
		return
	}
	collections, err := h.records.Collections(r.Context(), core.Principal{})
	if err != nil {
		respondError(w, err)
		return
	}
	if collections == nil || len(collections) > 1024 {
		discoveryUnavailable(w)
		return
	}
	for i, c := range collections {
		if _, err = syntax.ParseNSID(c.String()); err != nil || i > 0 && collections[i-1] >= c {
			discoveryUnavailable(w)
			return
		}
	}
	document, err := h.identity.FetchDocument(r.Context(), h.claim.DID)
	if err != nil || len(document) > 32768 {
		discoveryUnavailable(w)
		return
	}
	document = bytes.Clone(document)
	correct, err := hostidentity.InspectHostedIdentity(r.Context(), h.claim, document, h.identity)
	if err != nil || r.Context().Err() != nil {
		discoveryUnavailable(w)
		return
	}
	names := make([]string, len(collections))
	for i, c := range collections {
		names[i] = c.String()
	}
	respondJSON(w, 200, struct {
		DID             syntax.DID      `json:"did"`
		Handle          syntax.Handle   `json:"handle"`
		DIDDoc          json.RawMessage `json:"didDoc"`
		Collections     []string        `json:"collections"`
		HandleIsCorrect bool            `json:"handleIsCorrect"`
	}{h.claim.DID, h.claim.Handle, json.RawMessage(document), names, correct})
}
func (h *DiscoveryHandler) phase(ctx context.Context) (core.AccountPhase, error) {
	phase, err := h.actor.Status(ctx)
	if err != nil || phase != core.AccountActive && phase != core.AccountDeactivated {
		return "", core.ErrInvalid
	}
	return phase, nil
}
func (h *DiscoveryHandler) status(w http.ResponseWriter, r *http.Request) {
	q, err := recordQuery(r, []string{"did"})
	if err != nil {
		respondError(w, err)
		return
	}
	did, err := syntax.ParseDID(q.Get("did"))
	if err != nil {
		respondError(w, core.ErrInvalid)
		return
	}
	if did != h.claim.DID {
		respondJSON(w, 400, map[string]string{"error": "RepoNotFound"})
		return
	}
	phase, err := h.phase(r.Context())
	if err != nil {
		discoveryUnavailable(w)
		return
	}
	result := struct {
		DID    syntax.DID `json:"did"`
		Active bool       `json:"active"`
		Status string     `json:"status,omitempty"`
		Rev    string     `json:"rev,omitempty"`
	}{DID: did, Active: phase == core.AccountActive}
	if phase == core.AccountDeactivated {
		result.Status = "deactivated"
	} else {
		head, e := h.records.Head(r.Context(), core.Principal{})
		if e != nil || !head.Commit.Defined() {
			discoveryUnavailable(w)
			return
		}
		if _, e = syntax.ParseTID(head.Rev.String()); e != nil {
			discoveryUnavailable(w)
			return
		}
		result.Rev = head.Rev.String()
	}
	if r.Context().Err() != nil {
		discoveryUnavailable(w)
		return
	}
	respondJSON(w, 200, result)
}
func (h *DiscoveryHandler) list(w http.ResponseWriter, r *http.Request) {
	q, err := recordQuery(r, nil, "limit", "cursor")
	if err != nil {
		respondError(w, err)
		return
	}
	if _, err = parseBoundedInt(q, "limit", 1, 1000, 0); err != nil {
		respondError(w, err)
		return
	}
	cursor := q.Get("cursor")
	if cursor != "" && cursor != h.claim.DID.String() {
		respondError(w, core.ErrInvalid)
		return
	}
	phase, err := h.phase(r.Context())
	if err != nil {
		discoveryUnavailable(w)
		return
	}
	type row struct {
		DID    string `json:"did"`
		Head   string `json:"head"`
		Rev    string `json:"rev"`
		Active bool   `json:"active"`
	}
	out := struct {
		Repos  []row  `json:"repos"`
		Cursor string `json:"cursor,omitempty"`
	}{Repos: []row{}}
	if phase == core.AccountActive {
		head, e := h.records.Head(r.Context(), core.Principal{})
		if e != nil || !head.Commit.Defined() {
			discoveryUnavailable(w)
			return
		}
		if _, e = syntax.ParseTID(head.Rev.String()); e != nil {
			discoveryUnavailable(w)
			return
		}
		if cursor == "" {
			out.Repos = append(out.Repos, row{h.claim.DID.String(), head.Commit.String(), head.Rev.String(), true})
			out.Cursor = h.claim.DID.String()
		}
	}
	if r.Context().Err() != nil {
		discoveryUnavailable(w)
		return
	}
	respondJSON(w, 200, out)
}
