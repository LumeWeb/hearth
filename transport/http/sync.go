package http

import (
	"context"
	"errors"
	"net/http"
	"net/url"
	"strconv"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	"go.lumeweb.com/hearth/core"
)

type syncSource interface {
	Head(context.Context, core.Principal) (core.Head, error)
	Export(context.Context, core.Principal) ([]byte, error)
	Proof(context.Context, core.Principal, string) ([]byte, error)
	Blocks(context.Context, core.Principal, []cid.Cid) ([]byte, error)
}

type SyncHandler struct {
	did     syntax.DID
	records *core.RecordService
	source  syncSource
}

func NewSyncHandler(did syntax.DID, records *core.RecordService) (*SyncHandler, error) {
	if _, err := syntax.ParseDID(did.String()); err != nil || records == nil {
		return nil, core.ErrInvalid
	}
	return &SyncHandler{did: did, records: records}, nil
}

func (h *SyncHandler) reader() syncSource {
	if h.source != nil {
		return h.source
	}
	return h.records
}
func (h *SyncHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h == nil {
		respondError(w, core.ErrInvalid)
		return
	}
	path := r.URL.Path
	switch path {
	case "/xrpc/com.atproto.sync.getRepo", "/xrpc/com.atproto.sync.getRecord", "/xrpc/com.atproto.sync.getBlocks", "/xrpc/com.atproto.sync.getHead", "/xrpc/com.atproto.sync.getLatestCommit":
	default:
		http.NotFound(w, r)
		return
	}
	if !requireMethod(w, r, "GET") {
		return
	}
	if path == "/xrpc/com.atproto.sync.getBlocks" {
		h.blocks(w, r)
		return
	}
	required := []string{"did"}
	optional := []string{}
	if path == "/xrpc/com.atproto.sync.getRecord" {
		required = append(required, "collection", "rkey")
	}
	if path == "/xrpc/com.atproto.sync.getRepo" {
		optional = []string{"since"}
	}
	q, err := recordQuery(r, required, optional...)
	if err != nil {
		respondError(w, err)
		return
	}
	if q.Get("did") != h.did.String() {
		respondJSON(w, 400, map[string]string{"error": "RepoNotFound"})
		return
	}
	if q.Get("since") != "" {
		// Hearth does not retain a revision-to-block index. Returning the
		// current full CAR for an older revision would be misleading, so refuse
		// the request explicitly.
		respondJSON(w, 400, map[string]string{"error": "Unsupported"})
		return
	}
	if path == "/xrpc/com.atproto.sync.getHead" || path == "/xrpc/com.atproto.sync.getLatestCommit" {
		head, err := h.reader().Head(r.Context(), core.Principal{})
		if err != nil {
			if errors.Is(err, core.ErrNotFound) {
				name := "RepoNotFound"
				if path == "/xrpc/com.atproto.sync.getHead" {
					name = "HeadNotFound"
				}
				respondJSON(w, 400, map[string]string{"error": name})
				return
			}
			respondRecordError(w, err)
			return
		}
		if path == "/xrpc/com.atproto.sync.getLatestCommit" {
			respondJSON(w, 200, struct {
				CID string `json:"cid"`
				Rev string `json:"rev"`
			}{head.Commit.String(), head.Rev.String()})
		} else {
			respondJSON(w, 200, map[string]string{"root": head.Commit.String()})
		}
		return
	}
	var selected []byte
	if path == "/xrpc/com.atproto.sync.getRepo" {
		selected, err = h.reader().Export(r.Context(), core.Principal{})
	} else {
		var recordPath string
		recordPath, err = parseRecordPath(q.Get("collection"), q.Get("rkey"))
		if err == nil {
			selected, err = h.reader().Proof(r.Context(), core.Principal{}, recordPath)
		}
	}
	if err != nil {
		respondRecordError(w, err)
		return
	}
	serveCAR(w, selected)
}
func serveCAR(w http.ResponseWriter, raw []byte) {
	w.Header().Set("Content-Type", "application/vnd.ipld.car")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(raw)))
	w.WriteHeader(200)
	_, _ = w.Write(raw)
}
func (h *SyncHandler) blocks(w http.ResponseWriter, r *http.Request) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil || len(q) != 2 || len(q["did"]) != 1 || q.Get("did") != h.did.String() || len(q["cids"]) < 1 || len(q["cids"]) > 200 {
		respondError(w, core.ErrInvalid)
		return
	}
	ids := make([]cid.Cid, 0, len(q["cids"]))
	for _, raw := range q["cids"] {
		id, e := parseRecordCID(raw)
		if e != nil {
			respondError(w, e)
			return
		}
		prefix := id.Prefix()
		if prefix.Codec != cid.DagCBOR || prefix.MhType != 0x12 || prefix.MhLength != 32 {
			respondError(w, core.ErrInvalid)
			return
		}
		ids = append(ids, id)
	}
	selected, err := h.reader().Blocks(r.Context(), core.Principal{}, ids)
	if errors.Is(err, core.ErrBlockNotFound) {
		respondJSON(w, 400, map[string]string{"error": "BlockNotFound"})
		return
	}
	if err != nil {
		respondRecordError(w, err)
		return
	}
	serveCAR(w, selected)
}
