package http

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	"go.lumeweb.com/hearth/core"
)

// RecordHandler serializes only local revision selection; actor acceptance
// itself remains conditional in the host's transactional actor authority.
type recordReadSource interface {
	Get(context.Context, core.Principal, string) (core.RecordView, error)
	List(context.Context, core.Principal, core.RecordQuery) (core.RecordPage, error)
}

type RecordHandler struct {
	mu      sync.Mutex
	did     syntax.DID
	handle  string
	records *core.RecordService
	source  recordReadSource
	auth    ResourceAuthenticator
}

func NewRecordHandler(did syntax.DID, handle string, records *core.RecordService, auth ResourceAuthenticator) (*RecordHandler, error) {
	h, err := syntax.ParseHandle(handle)
	if _, e := syntax.ParseDID(did.String()); e != nil || err != nil || h.String() != handle || records == nil || auth == nil {
		return nil, core.ErrInvalid
	}
	return &RecordHandler{did: did, handle: handle, records: records, auth: auth}, nil
}

func (h *RecordHandler) readSource() recordReadSource {
	if h.source != nil {
		return h.source
	}
	return h.records
}
func (h *RecordHandler) resolve(raw string) error {
	if raw == h.did.String() {
		return nil
	}
	handle, err := syntax.ParseHandle(raw)
	if err != nil || handle.Normalize().String() != strings.ToLower(h.handle) {
		return core.ErrNotFound
	}
	return nil
}
func recordWire(did syntax.DID, v core.RecordView) any {
	return struct {
		URI   string          `json:"uri"`
		CID   string          `json:"cid"`
		Value json.RawMessage `json:"value"`
	}{URI: "at://" + did.String() + "/" + v.Path, CID: v.CID.String(), Value: v.JSON}
}
func (h *RecordHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if h == nil {
		respondError(w, core.ErrInvalid)
		return
	}
	path := r.URL.Path
	method := "GET"
	switch path {
	case "/xrpc/com.atproto.repo.getRecord", "/xrpc/com.atproto.repo.listRecords":
	case "/xrpc/com.atproto.repo.createRecord", "/xrpc/com.atproto.repo.putRecord", "/xrpc/com.atproto.repo.deleteRecord", "/xrpc/com.atproto.repo.applyWrites":
		method = "POST"
	default:
		http.NotFound(w, r)
		return
	}
	if !requireMethod(w, r, method) {
		return
	}
	if method == "GET" {
		h.read(w, r)
		return
	}
	p, err := h.auth(w, r)
	if err != nil {
		respondError(w, err)
		return
	}
	if path == "/xrpc/com.atproto.repo.applyWrites" {
		h.apply(w, r, p)
	} else {
		h.write(w, r, p)
	}
}
func (h *RecordHandler) read(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path == "/xrpc/com.atproto.repo.getRecord" {
		q, err := recordQuery(r, []string{"repo", "collection", "rkey"}, "cid")
		if err != nil {
			respondError(w, err)
			return
		}
		if err = h.resolve(q.Get("repo")); err != nil {
			respondJSON(w, 400, map[string]string{"error": "RecordNotFound"})
			return
		}
		path, err := parseRecordPath(q.Get("collection"), q.Get("rkey"))
		if err != nil {
			respondError(w, err)
			return
		}
		record, err := h.readSource().Get(r.Context(), core.Principal{}, path)
		if err != nil {
			respondRecordError(w, err)
			return
		}
		if q.Has("cid") {
			selected, e := parseRecordCID(q.Get("cid"))
			if e != nil {
				respondError(w, e)
				return
			}
			if !selected.Equals(record.CID) {
				respondRecordError(w, core.ErrNotFound)
				return
			}
		}
		respondJSON(w, 200, recordWire(h.did, record))
		return
	}
	q, err := recordQuery(r, []string{"repo", "collection"}, "limit", "cursor", "reverse")
	if err != nil {
		respondError(w, err)
		return
	}
	if err = h.resolve(q.Get("repo")); err != nil {
		respondJSON(w, 400, map[string]string{"error": "RepoNotFound"})
		return
	}
	collection, err := syntax.ParseNSID(q.Get("collection"))
	if err != nil {
		respondError(w, core.ErrInvalid)
		return
	}
	query := core.RecordQuery{Collection: collection, Cursor: q.Get("cursor")}
	query.Limit, err = parseBoundedInt(q, "limit", 1, 100, 0)
	if err != nil {
		respondError(w, err)
		return
	}
	if q.Has("reverse") {
		query.Reverse, err = strconv.ParseBool(q.Get("reverse"))
		if err != nil || q.Get("reverse") != "true" && q.Get("reverse") != "false" {
			respondError(w, core.ErrInvalid)
			return
		}
	}
	page, err := h.readSource().List(r.Context(), core.Principal{}, query)
	if err != nil {
		respondRecordError(w, err)
		return
	}
	items := make([]any, 0, len(page.Records))
	for _, value := range page.Records {
		items = append(items, recordWire(h.did, value))
	}
	respondJSON(w, 200, struct {
		Records []any  `json:"records"`
		Cursor  string `json:"cursor,omitempty"`
	}{Records: items, Cursor: page.Cursor})
}

type recordInput struct {
	Repo, Collection string
	RKey             json.RawMessage `json:"rkey"`
	Record           json.RawMessage `json:"record"`
	Validate         json.RawMessage `json:"validate"`
	SwapCommit       json.RawMessage `json:"swapCommit"`
	SwapRecord       json.RawMessage `json:"swapRecord"`
}

func (h *RecordHandler) write(w http.ResponseWriter, r *http.Request, p core.Principal) {
	var in recordInput
	if err := decodeBoundedRequest(w, r, &in, 1<<20); err != nil {
		respondError(w, err)
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.resolve(in.Repo); err != nil {
		respondJSON(w, 400, map[string]string{"error": "RepoNotFound"})
		return
	}
	mode, err := wireValidation(in.Validate)
	if err != nil {
		respondError(w, err)
		return
	}
	create := r.URL.Path == "/xrpc/com.atproto.repo.createRecord"
	put := r.URL.Path == "/xrpc/com.atproto.repo.putRecord"
	if create && len(in.SwapRecord) > 0 || !put && !create && (len(in.Record) > 0 || len(in.Validate) > 0) {
		respondError(w, core.ErrInvalid)
		return
	}
	key := ""
	if len(in.RKey) > 0 {
		if string(in.RKey) == "null" || json.Unmarshal(in.RKey, &key) != nil || key == "" {
			respondError(w, core.ErrInvalid)
			return
		}
	}
	if !create && key == "" {
		respondError(w, core.ErrInvalid)
		return
	}
	if _, err := syntax.ParseNSID(in.Collection); err != nil {
		respondError(w, core.ErrInvalid)
		return
	}
	if create || put {
		var shape struct {
			Type string `json:"$type"`
		}
		if len(in.Record) == 0 || json.Unmarshal(in.Record, &shape) != nil || shape.Type != in.Collection {
			respondError(w, core.ErrInvalid)
			return
		}
	}
	path := ""
	if key != "" {
		path, err = parseRecordPath(in.Collection, key)
		if err != nil {
			respondError(w, err)
			return
		}
	}
	head, err := h.records.Head(r.Context(), p)
	if err != nil {
		respondRecordError(w, err)
		return
	}
	rev, err := nextRevision(head.Rev)
	if err != nil {
		respondError(w, err)
		return
	}
	if create && key == "" {
		key = rev.String()
	}
	if path == "" {
		path, err = parseRecordPath(in.Collection, key)
		if err != nil {
			respondError(w, err)
			return
		}
	}
	commitGuard, err := optionalCID(in.SwapCommit, false)
	if err != nil {
		respondError(w, err)
		return
	}
	var swap cid.Cid
	if commitGuard != nil {
		swap = *commitGuard
	}
	var recordGuard *cid.Cid
	if !create {
		recordGuard, err = optionalCID(in.SwapRecord, put)
		if err != nil {
			respondError(w, err)
			return
		}
	}
	if !create && !put && recordGuard != nil && !recordGuard.Defined() {
		respondError(w, core.ErrInvalid)
		return
	}
	action := core.CreateRecord
	if !create {
		_, e := h.records.Get(r.Context(), p, path)
		if e == nil {
			if put {
				action = core.UpdateRecord
			} else {
				action = core.DeleteRecord
			}
		} else if errors.Is(e, core.ErrNotFound) {
			if !put {
				if recordGuard != nil || commitGuard != nil && !commitGuard.Equals(head.Commit) {
					respondRecordError(w, core.ErrConflict)
					return
				}
				respondJSON(w, 200, struct{}{})
				return
			}
			action = core.CreateRecord
		} else {
			respondRecordError(w, e)
			return
		}
	}
	id, err := requestID()
	if err != nil {
		respondError(w, err)
		return
	}
	write := core.Write{Action: action, Path: path, Record: in.Record, SwapRecord: recordGuard, Validation: mode}
	if action == core.DeleteRecord {
		write.Record = nil
	}
	accepted, err := h.records.Apply(r.Context(), p, core.Mutation{ID: id, Rev: rev, SwapCommit: swap, Writes: []core.Write{write}})
	if err != nil {
		respondRecordError(w, err)
		return
	}
	meta := struct {
		CID string `json:"cid"`
		Rev string `json:"rev"`
	}{accepted.Snapshot.Head.Commit.String(), accepted.Snapshot.Head.Rev.String()}
	if action == core.DeleteRecord {
		respondJSON(w, 200, struct {
			Commit any `json:"commit"`
		}{meta})
		return
	}
	respondJSON(w, 200, struct {
		URI    string `json:"uri"`
		CID    string `json:"cid"`
		Commit any    `json:"commit"`
	}{"at://" + h.did.String() + "/" + path, accepted.Results[0].CID.String(), meta})
}
func (h *RecordHandler) apply(w http.ResponseWriter, r *http.Request, p core.Principal) {
	var in struct {
		Repo       string          `json:"repo"`
		Validate   json.RawMessage `json:"validate"`
		SwapCommit json.RawMessage `json:"swapCommit"`
		Writes     *[]struct {
			Type       string          `json:"$type"`
			Collection string          `json:"collection"`
			Key        json.RawMessage `json:"rkey"`
			Value      json.RawMessage `json:"value"`
		} `json:"writes"`
	}
	if err := decodeBoundedRequest(w, r, &in, 2_100_000); err != nil {
		respondError(w, err)
		return
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if in.Writes == nil || len(*in.Writes) > 200 {
		respondError(w, core.ErrInvalid)
		return
	}
	if err := h.resolve(in.Repo); err != nil {
		respondJSON(w, 400, map[string]string{"error": "RepoNotFound"})
		return
	}
	mode, err := wireValidation(in.Validate)
	if err != nil {
		respondError(w, err)
		return
	}
	guard, err := optionalCID(in.SwapCommit, false)
	if err != nil {
		respondError(w, err)
		return
	}
	head, err := h.records.Head(r.Context(), p)
	if err != nil {
		respondRecordError(w, err)
		return
	}
	base, err := nextRevision(head.Rev)
	if err != nil {
		respondError(w, err)
		return
	}
	if base.Integer() > math.MaxInt64-uint64(len(*in.Writes)+1) {
		respondError(w, core.ErrInvalid)
		return
	}
	writes := make([]core.Write, 0, len(*in.Writes))
	generated := uint64(0)
	for _, op := range *in.Writes {
		var action core.WriteAction
		switch op.Type {
		case "com.atproto.repo.applyWrites#create":
			action = core.CreateRecord
		case "com.atproto.repo.applyWrites#update":
			action = core.UpdateRecord
		case "com.atproto.repo.applyWrites#delete":
			action = core.DeleteRecord
		default:
			respondError(w, core.ErrInvalid)
			return
		}
		key := ""
		if len(op.Key) > 0 {
			if string(op.Key) == "null" || json.Unmarshal(op.Key, &key) != nil || key == "" {
				respondError(w, core.ErrInvalid)
				return
			}
		}
		if key == "" {
			if action != core.CreateRecord {
				respondError(w, core.ErrInvalid)
				return
			}
			key = syntax.NewTIDFromInteger(base.Integer() + generated).String()
			generated++
		}
		path, err := parseRecordPath(op.Collection, key)
		if err != nil {
			respondError(w, err)
			return
		}
		if action == core.DeleteRecord {
			if len(op.Value) != 0 {
				respondError(w, core.ErrInvalid)
				return
			}
		} else {
			var shape struct {
				Type string `json:"$type"`
			}
			if len(op.Value) == 0 || string(op.Value) == "null" || json.Unmarshal(op.Value, &shape) != nil || shape.Type != op.Collection {
				respondError(w, core.ErrInvalid)
				return
			}
		}
		writes = append(writes, core.Write{Action: action, Path: path, Record: op.Value, Validation: mode})
	}
	rev := syntax.NewTIDFromInteger(base.Integer() + generated)
	if rev <= head.Rev {
		respondError(w, core.ErrInvalid)
		return
	}
	id, err := requestID()
	if err != nil {
		respondError(w, err)
		return
	}
	mutation := core.Mutation{ID: id, Rev: rev, Writes: writes}
	if guard != nil {
		mutation.SwapCommit = *guard
	}
	accepted, err := h.records.Apply(r.Context(), p, mutation)
	if err != nil {
		respondRecordError(w, err)
		return
	}
	type item struct {
		Type             string `json:"$type"`
		URI              string `json:"uri,omitempty"`
		CID              string `json:"cid,omitempty"`
		ValidationStatus string `json:"validationStatus,omitempty"`
	}
	result := make([]item, 0, len(accepted.Results))
	for _, value := range accepted.Results {
		entry := item{Type: "com.atproto.repo.applyWrites#" + string(value.Action) + "Result"}
		if value.Action != core.DeleteRecord {
			entry.URI = "at://" + h.did.String() + "/" + value.Path
			entry.CID = value.CID.String()
			entry.ValidationStatus = value.ValidationStatus
		}
		result = append(result, entry)
	}
	respondJSON(w, 200, struct {
		Commit  any    `json:"commit"`
		Results []item `json:"results"`
	}{struct {
		CID string `json:"cid"`
		Rev string `json:"rev"`
	}{accepted.Snapshot.Head.Commit.String(), accepted.Snapshot.Head.Rev.String()}, result})
}
