package http

import (
	"errors"
	"net/http"
	"strconv"

	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/core"
)

type BlobHandler struct {
	did   syntax.DID
	blobs *core.Blobs
	auth  ResourceAuthenticator
}

func NewBlobHandler(did syntax.DID, blobs *core.Blobs, auth ResourceAuthenticator) (*BlobHandler, error) {
	if _, err := syntax.ParseDID(did.String()); err != nil || blobs == nil || auth == nil {
		return nil, core.ErrInvalid
	}
	return &BlobHandler{did, blobs, auth}, nil
}
func (h *BlobHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h == nil {
		respondError(w, core.ErrInvalid)
		return
	}
	switch r.URL.Path {
	case "/xrpc/com.atproto.repo.uploadBlob":
		if !requireMethod(w, r, "POST") {
			return
		}
		p, err := h.auth(w, r)
		if err != nil {
			respondError(w, err)
			return
		}
		if r.Body == nil {
			respondError(w, core.ErrInvalid)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, core.MaxBlobUploadBytes+1)
		ref, err := h.blobs.Upload(r.Context(), p, r.Header.Get("Content-Type"), r.Body)
		if err != nil {
			respondRecordError(w, err)
			return
		}
		respondJSON(w, 200, struct {
			Blob atdata.Blob `json:"blob"`
		}{atdata.Blob{Ref: atdata.CIDLink(ref.CID), MimeType: ref.MIMEType, Size: ref.Size}})
	case "/xrpc/com.atproto.sync.listBlobs", "/xrpc/com.atproto.repo.listMissingBlobs":
		h.list(w, r)
	case "/xrpc/com.atproto.sync.getBlob":
		if !requireMethod(w, r, "GET") {
			return
		}
		q, err := recordQuery(r, []string{"did", "cid"})
		if err != nil {
			respondError(w, err)
			return
		}
		if q.Get("did") != h.did.String() {
			respondJSON(w, 400, map[string]string{"error": "RepoNotFound"})
			return
		}
		id, err := parseRecordCID(q.Get("cid"))
		if err != nil {
			respondError(w, err)
			return
		}
		blob, err := h.blobs.Get(r.Context(), id)
		if errors.Is(err, core.ErrBlobUnavailable) || errors.Is(err, core.ErrNotFound) {
			respondJSON(w, 400, map[string]string{"error": "BlobNotFound"})
			return
		}
		if err != nil {
			respondRecordError(w, err)
			return
		}
		w.Header().Set("Content-Disposition", "attachment")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Cache-Control", "public, max-age=300")
		w.Header().Set("Content-Type", blob.Ref.MIMEType)
		w.Header().Set("Content-Length", strconv.Itoa(len(blob.Bytes)))
		w.WriteHeader(200)
		_, _ = w.Write(blob.Bytes)
	default:
		http.NotFound(w, r)
	}
}
func (h *BlobHandler) list(w http.ResponseWriter, r *http.Request) {
	if !requireMethod(w, r, "GET") {
		return
	}
	missing := r.URL.Path == "/xrpc/com.atproto.repo.listMissingBlobs"
	var p core.Principal
	var err error
	if missing {
		p, err = h.auth(w, r)
		if err != nil {
			respondError(w, err)
			return
		}
	}
	required := []string{}
	optional := []string{"limit", "cursor"}
	if !missing {
		required = []string{"did"}
		optional = append(optional, "since")
	}
	q, err := recordQuery(r, required, optional...)
	if err != nil {
		respondError(w, err)
		return
	}
	if !missing {
		if q.Get("did") != h.did.String() {
			respondJSON(w, 400, map[string]string{"error": "RepoNotFound"})
			return
		}
		if q.Get("since") != "" {
			respondJSON(w, 400, map[string]string{"error": "Unsupported"})
			return
		}
	}
	limit, err := parseBoundedInt(q, "limit", 1, 1000, 0)
	if err != nil {
		respondError(w, err)
		return
	}
	page, err := h.blobs.List(r.Context(), p, missing, limit, q.Get("cursor"))
	if err != nil {
		respondRecordError(w, err)
		return
	}
	if missing {
		type row struct {
			CID       string `json:"cid"`
			RecordURI string `json:"recordUri"`
		}
		rows := make([]row, 0, len(page.Items))
		for _, item := range page.Items {
			rows = append(rows, row{item.CID.String(), item.RecordURI.String()})
		}
		respondJSON(w, 200, struct {
			Blobs  []row  `json:"blobs"`
			Cursor string `json:"cursor,omitempty"`
		}{rows, page.Cursor})
		return
	}
	ids := make([]string, 0, len(page.Items))
	for _, item := range page.Items {
		ids = append(ids, item.CID.String())
	}
	respondJSON(w, 200, struct {
		CIDs   []string `json:"cids"`
		Cursor string   `json:"cursor,omitempty"`
	}{ids, page.Cursor})
}
