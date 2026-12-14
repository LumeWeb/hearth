package http

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"

	"github.com/ipfs/go-cid"
	"go.lumeweb.com/hearth/core"
	"go.lumeweb.com/hearth/legacyauth"
)

type AccountAdmissionInput struct {
	DID               string          `json:"did"`
	Handle            string          `json:"handle"`
	Password          string          `json:"password"`
	Email             string          `json:"email"`
	InviteCode        string          `json:"inviteCode"`
	VerificationCode  string          `json:"verificationCode"`
	VerificationPhone string          `json:"verificationPhone"`
	RecoveryKey       string          `json:"recoveryKey"`
	PLCOperation      json.RawMessage `json:"plcOp"`
}
type AccountAdmission func(context.Context, AccountAdmissionInput, string) (legacyauth.TokenPair, error)
type AdmissionHandler struct{ admit AccountAdmission }

func NewAdmissionHandler(admit AccountAdmission) (*AdmissionHandler, error) {
	if admit == nil {
		return nil, core.ErrInvalid
	}
	return &AdmissionHandler{admit}, nil
}
func (h *AdmissionHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h == nil {
		respondError(w, core.ErrInvalid)
		return
	}
	if r.URL.Path != "/xrpc/com.atproto.server.createAccount" {
		http.NotFound(w, r)
		return
	}
	if !requireMethod(w, r, "POST") {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.RawQuery != "" {
		respondError(w, core.ErrInvalid)
		return
	}
	proof, err := bearer(r)
	if err != nil {
		respondError(w, err)
		return
	}
	var in AccountAdmissionInput
	if err = decodeRequest(w, r, &in); err != nil {
		respondError(w, err)
		return
	}
	if in.DID == "" || in.Handle == "" || in.Password == "" {
		respondError(w, core.ErrInvalid)
		return
	}
	if in.Email != "" || in.InviteCode != "" || in.VerificationCode != "" || in.VerificationPhone != "" || in.RecoveryKey != "" || len(in.PLCOperation) != 0 {
		respondJSON(w, 400, map[string]string{"error": "Unsupported"})
		return
	}
	pair, err := h.admit(r.Context(), in, proof)
	if err != nil {
		respondRecordError(w, err)
		return
	}
	respondJSON(w, 200, struct {
		AccessJWT  string `json:"accessJwt"`
		RefreshJWT string `json:"refreshJwt"`
		DID        string `json:"did"`
		Handle     string `json:"handle"`
		Active     bool   `json:"active"`
	}{pair.AccessJWT, pair.RefreshJWT, in.DID, in.Handle, false})
}

// DefaultMaxImportHTTPBytes is the wire default. Embeddings that raise the
// repository MaxImportBytes must raise this too, normally with SetMaxBytes.
const DefaultMaxImportHTTPBytes int64 = 64 << 20

type ImportOperation func(context.Context, core.Principal, core.ImportInput) (core.ImportReceipt, error)
type ImportHandler struct {
	importer ImportOperation
	auth     func(*http.Request) (core.Principal, error)
	prepared cid.Cid
	maxBytes int64
}

func NewImportHandler(importer ImportOperation, auth func(*http.Request) (core.Principal, error), prepared cid.Cid) (*ImportHandler, error) {
	return NewImportHandlerWithLimit(importer, auth, prepared, DefaultMaxImportHTTPBytes)
}

// NewImportHandlerWithLimit accepts CAR bodies up to maxBytes. A non-positive
// value selects DefaultMaxImportHTTPBytes.
func NewImportHandlerWithLimit(importer ImportOperation, auth func(*http.Request) (core.Principal, error), prepared cid.Cid, maxBytes int64) (*ImportHandler, error) {
	if importer == nil || auth == nil || !prepared.Defined() {
		return nil, core.ErrInvalid
	}
	if maxBytes <= 0 {
		maxBytes = DefaultMaxImportHTTPBytes
	}
	return &ImportHandler{importer: importer, auth: auth, prepared: prepared, maxBytes: maxBytes}, nil
}

// SetMaxBytes changes the wire limit for later requests. It is safe to call
// before serving; concurrent use with in-flight requests requires embedding
// synchronization.
func (h *ImportHandler) SetMaxBytes(maxBytes int64) error {
	if h == nil || maxBytes <= 0 {
		return core.ErrInvalid
	}
	h.maxBytes = maxBytes
	return nil
}

// SetMaxBytesFromLimits aligns the wire limit with repository limits.
func (h *ImportHandler) SetMaxBytesFromLimits(limits core.Limits) error {
	if limits.MaxImportBytes == 0 {
		limits.MaxImportBytes = core.DefaultMaxImportBytes
	}
	return h.SetMaxBytes(int64(limits.MaxImportBytes))
}

func (h *ImportHandler) maxImportBytes() int64 {
	if h == nil || h.maxBytes <= 0 {
		return DefaultMaxImportHTTPBytes
	}
	return h.maxBytes
}
func (h *ImportHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h == nil {
		respondError(w, core.ErrInvalid)
		return
	}
	if r.URL.Path != "/xrpc/com.atproto.repo.importRepo" {
		http.NotFound(w, r)
		return
	}
	if !requireMethod(w, r, "POST") {
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	if r.URL.RawQuery != "" || r.Body == nil || r.ContentLength == 0 || r.ContentLength < -1 {
		respondError(w, core.ErrInvalid)
		return
	}
	media, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/vnd.ipld.car" || len(params) != 0 {
		respondError(w, core.ErrInvalid)
		return
	}
	if r.ContentLength > h.maxImportBytes() {
		respondRecordError(w, core.ErrTooLarge)
		return
	}
	principal, err := h.auth(r)
	if err != nil {
		respondError(w, err)
		return
	}
	wire, err := io.ReadAll(http.MaxBytesReader(w, r.Body, h.maxImportBytes()))
	if err != nil {
		var oversized *http.MaxBytesError
		if errors.As(err, &oversized) {
			respondRecordError(w, core.ErrTooLarge)
		} else {
			respondError(w, core.ErrInvalid)
		}
		return
	}
	if len(wire) == 0 || r.ContentLength >= 0 && int64(len(wire)) != r.ContentLength {
		respondError(w, core.ErrInvalid)
		return
	}
	id := r.Header.Get("X-Import-ID")
	if len(r.Header.Values("X-Import-ID")) > 1 {
		respondError(w, core.ErrInvalid)
		return
	}
	if id == "" {
		sum := sha256.Sum256(wire)
		id = "import:" + hex.EncodeToString(sum[:16])
	}
	_, err = h.importer(r.Context(), principal, core.ImportInput{ID: id, ExpectedHead: h.prepared, ContentLength: int64(len(wire)), CAR: bytes.NewReader(wire)})
	if err != nil {
		respondRecordError(w, err)
		return
	}
	w.Header().Set("X-Import-ID", id)
	respondJSON(w, 200, struct{}{})
}
