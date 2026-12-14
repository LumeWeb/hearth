package http

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/core"
	"go.lumeweb.com/hearth/plc"
)

type PLCSigner interface {
	RequestPLCSignature(context.Context, core.Principal) error
	SignPLC(context.Context, core.Principal, json.RawMessage) (json.RawMessage, error)
}
type PLCSubmitter interface {
	SubmitPLC(context.Context, core.Principal, json.RawMessage) (plc.PLCSubmitObservation, error)
}
type PLCHandler struct {
	actor        syntax.DID
	signer       PLCSigner
	submitter    PLCSubmitter
	authenticate func(*http.Request) (core.Principal, error)
}

func NewPLCHandler(actor syntax.DID, signer PLCSigner, submitter PLCSubmitter, authenticate func(*http.Request) (core.Principal, error)) (*PLCHandler, error) {
	if _, err := syntax.ParseDID(actor.String()); err != nil || actor.Method() != "plc" || signer == nil && submitter == nil || authenticate == nil {
		return nil, core.ErrInvalid
	}
	return &PLCHandler{actor, signer, submitter, authenticate}, nil
}
func respondPLCError(w http.ResponseWriter, err error) {
	if errors.Is(err, plc.ErrUnsupported) {
		respondJSON(w, 501, map[string]string{"error": "MethodNotImplemented"})
		return
	}
	respondRecordError(w, err)
}
func (h *PLCHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h == nil {
		respondError(w, core.ErrInvalid)
		return
	}
	kind := ""
	switch r.URL.Path {
	case "/xrpc/com.atproto.identity.requestPlcOperationSignature":
		kind = "request"
	case "/xrpc/com.atproto.identity.signPlcOperation":
		kind = "sign"
	case "/xrpc/com.atproto.identity.submitPlcOperation":
		kind = "submit"
	default:
		http.NotFound(w, r)
		return
	}
	if kind == "submit" && h.submitter == nil || kind != "submit" && h.signer == nil {
		http.NotFound(w, r)
		return
	}
	if !requireMethod(w, r, "POST") {
		return
	}
	if r.URL.RawQuery != "" || r.URL.ForceQuery {
		respondError(w, core.ErrInvalid)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	owner, err := h.authenticate(r)
	if err != nil {
		respondPLCError(w, err)
		return
	}
	if owner.Subject != h.actor || owner.Proof == "" {
		respondPLCError(w, core.ErrDenied)
		return
	}
	if kind == "request" {
		if r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			respondPLCError(w, core.ErrInvalid)
			return
		}
		if err = h.signer.RequestPLCSignature(r.Context(), owner); err != nil {
			respondPLCError(w, err)
			return
		}
		respondJSON(w, 200, struct{}{})
		return
	}
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		respondPLCError(w, core.ErrInvalid)
		return
	}
	limit := int64(32768)
	if kind == "submit" {
		limit += 64
	}
	control := http.NewResponseController(w)
	if e := control.SetReadDeadline(time.Now().Add(5 * time.Second)); e == nil {
		// Reset the deadline after handling; a reset failure cannot change the response.
		defer func() { _ = control.SetReadDeadline(time.Time{}) }()
	} else if !errors.Is(e, http.ErrNotSupported) {
		respondPLCError(w, core.ErrInvalid)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, limit))
	if err != nil || core.CheckObjectJSON(raw, 16) != nil {
		respondPLCError(w, core.ErrInvalid)
		return
	}
	if kind == "sign" {
		operation, e := h.signer.SignPLC(r.Context(), owner, raw)
		if e != nil {
			respondPLCError(w, e)
			return
		}
		if len(operation) == 0 || len(operation) > 32768 || !json.Valid(operation) {
			respondPLCError(w, core.ErrInvalid)
			return
		}
		respondJSON(w, 200, struct {
			Operation json.RawMessage `json:"operation"`
		}{operation})
		return
	}
	var wrapper map[string]json.RawMessage
	if json.Unmarshal(raw, &wrapper) != nil || len(wrapper) != 1 {
		respondPLCError(w, core.ErrInvalid)
		return
	}
	operation, ok := wrapper["operation"]
	trimmed := bytes.TrimSpace(operation)
	if !ok || len(operation) == 0 || len(operation) > 32768 || len(trimmed) == 0 || trimmed[0] != '{' {
		respondPLCError(w, core.ErrInvalid)
		return
	}
	observed, err := h.submitter.SubmitPLC(r.Context(), owner, operation)
	if err != nil {
		respondPLCError(w, err)
		return
	}
	id, err := plc.PLCOperationCID(operation)
	if err != nil || observed.DID != h.actor || !observed.CID.Equals(id) {
		respondPLCError(w, core.ErrInvalid)
		return
	}
	respondJSON(w, 200, struct{}{})
}
