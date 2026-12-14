package http

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
	"go.lumeweb.com/hearth/core"
)

type wireSource struct {
	err error
}

func (s wireSource) Head(context.Context, core.Principal) (core.Head, error) {
	return core.Head{}, s.err
}
func (s wireSource) Export(context.Context, core.Principal) ([]byte, error) {
	if s.err != nil {
		return nil, s.err
	}
	return []byte("car"), nil
}
func (s wireSource) Proof(context.Context, core.Principal, string) ([]byte, error) {
	return nil, s.err
}
func (s wireSource) Blocks(context.Context, core.Principal, []cid.Cid) ([]byte, error) {
	if s.err != nil {
		return nil, s.err
	}
	return []byte("car"), nil
}

type wireRecordSource struct {
	err error
}

func (s wireRecordSource) Get(context.Context, core.Principal, string) (core.RecordView, error) {
	return core.RecordView{}, s.err
}
func (s wireRecordSource) List(context.Context, core.Principal, core.RecordQuery) (core.RecordPage, error) {
	return core.RecordPage{}, s.err
}

func wireDID(t *testing.T) syntax.DID {
	t.Helper()
	did, err := syntax.ParseDID("did:example:alice")
	if err != nil {
		t.Fatal(err)
	}
	return did
}

func wireCID(t *testing.T) cid.Cid {
	t.Helper()
	id, err := cid.NewPrefixV1(cid.DagCBOR, multihash.SHA2_256).Sum([]byte("wire"))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestGetBlocksAcceptsUpToTwoHundred(t *testing.T) {
	did := wireDID(t)
	id := wireCID(t)
	handler := &SyncHandler{did: did, source: wireSource{}}
	for _, count := range []int{1, 200, 201} {
		values := url.Values{}
		values.Set("did", did.String())
		for range count {
			values.Add("cids", id.String())
		}
		r := httptest.NewRequest("GET", "/xrpc/com.atproto.sync.getBlocks?"+values.Encode(), nil)
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		want := 200
		if count > 200 {
			want = 400
		}
		if w.Code != want {
			t.Fatalf("count=%d status=%d want=%d body=%s", count, w.Code, want, w.Body.String())
		}
	}
}

func TestGetBlocksOversizeReturnsTooLarge(t *testing.T) {
	did := wireDID(t)
	id := wireCID(t)
	handler := &SyncHandler{did: did, source: wireSource{err: core.ErrTooLarge}}
	values := url.Values{}
	values.Set("did", did.String())
	values.Add("cids", id.String())
	r := httptest.NewRequest("GET", "/xrpc/com.atproto.sync.getBlocks?"+values.Encode(), nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != 413 || !strings.Contains(w.Body.String(), "TooLarge") {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestWireErrorStatusTable(t *testing.T) {
	for _, tc := range []struct {
		name   string
		err    error
		status int
		code   string
		record bool
	}{
		{"conflict", core.ErrConflict, 400, "InvalidSwap", false},
		{"too large", core.ErrTooLarge, 413, "TooLarge", false},
		{"record missing", core.ErrNotFound, 404, "RecordNotFound", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			if tc.record {
				respondRecordError(w, tc.err)
			} else {
				respondError(w, tc.err)
			}
			if w.Code != tc.status || !strings.Contains(w.Body.String(), tc.code) {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}
}

func TestForeignRepositoryIdentitiesAreRejected(t *testing.T) {
	did := wireDID(t)
	record := &RecordHandler{did: did, handle: "alice.test", source: wireRecordSource{err: core.ErrNotFound}, auth: func(http.ResponseWriter, *http.Request) (core.Principal, error) {
		return core.Principal{}, nil
	}}
	r := httptest.NewRequest("GET", "/xrpc/com.atproto.repo.getRecord?repo=did:example:bob&collection=app.bsky.feed.post&rkey=3jqfcqzm3fo2j", nil)
	w := httptest.NewRecorder()
	record.ServeHTTP(w, r)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "RecordNotFound") {
		t.Fatalf("foreign record: %d %s", w.Code, w.Body.String())
	}

	sync := &SyncHandler{did: did, source: wireSource{}}
	r = httptest.NewRequest("GET", "/xrpc/com.atproto.sync.getRepo?did=did:example:bob", nil)
	w = httptest.NewRecorder()
	sync.ServeHTTP(w, r)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "RepoNotFound") {
		t.Fatalf("foreign sync: %d %s", w.Code, w.Body.String())
	}

	blobs := &BlobHandler{did: did}
	r = httptest.NewRequest("GET", "/xrpc/com.atproto.sync.getBlob?did=did:example:bob&cid="+wireCID(t).String(), nil)
	w = httptest.NewRecorder()
	blobs.ServeHTTP(w, r)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "RepoNotFound") {
		t.Fatalf("foreign blob: %d %s", w.Code, w.Body.String())
	}
}

func TestMissingRecordReturnsRecordNotFound(t *testing.T) {
	did := wireDID(t)
	handler := &RecordHandler{did: did, handle: "alice.test", source: wireRecordSource{err: core.ErrNotFound}, auth: func(http.ResponseWriter, *http.Request) (core.Principal, error) {
		return core.Principal{}, nil
	}}
	r := httptest.NewRequest("GET", "/xrpc/com.atproto.repo.getRecord?repo=did:example:alice&collection=app.bsky.feed.post&rkey=3jqfcqzm3fo2j", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != 404 || !strings.Contains(w.Body.String(), "RecordNotFound") {
		t.Fatalf("missing record: %d %s", w.Code, w.Body.String())
	}
}

func TestCORSPreflightAndNormalRequest(t *testing.T) {
	called := false
	handler := CORS(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		called = true
		w.WriteHeader(204)
	}))
	r := httptest.NewRequest("OPTIONS", "/xrpc/com.atproto.repo.getRecord", nil)
	r.Header.Set("Origin", "https://app.example")
	r.Header.Set("Access-Control-Request-Method", "GET")
	r.Header.Set("Access-Control-Request-Headers", "authorization, content-type")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if called || w.Code != 204 || w.Header().Get("Access-Control-Allow-Origin") != "*" ||
		w.Header().Get("Access-Control-Allow-Methods") == "" || w.Header().Get("Access-Control-Allow-Headers") != "authorization, content-type" {
		t.Fatalf("preflight: called=%t code=%d headers=%v", called, w.Code, w.Header())
	}
	r = httptest.NewRequest("GET", "/xrpc/com.atproto.repo.getRecord", nil)
	r.Header.Set("Origin", "https://app.example")
	w = httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if !called || w.Header().Get("Access-Control-Allow-Origin") != "*" {
		t.Fatalf("normal: called=%t headers=%v", called, w.Header())
	}
}

func TestHandlerPreflightWithoutWrapper(t *testing.T) {
	did := wireDID(t)
	handler := &SyncHandler{did: did, source: wireSource{}}
	r := httptest.NewRequest("OPTIONS", "/xrpc/com.atproto.sync.getRepo", nil)
	r.Header.Set("Origin", "https://app.example")
	r.Header.Set("Access-Control-Request-Method", "GET")
	r.Header.Set("Access-Control-Request-Headers", "authorization")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != 204 || w.Header().Get("Access-Control-Allow-Origin") != "*" ||
		w.Header().Get("Access-Control-Allow-Headers") != "authorization" {
		t.Fatalf("handler preflight: %d %v", w.Code, w.Header())
	}
}

func TestGetRepoRejectsHistoricalSince(t *testing.T) {
	did := wireDID(t)
	handler := &SyncHandler{did: did, source: wireSource{}}
	r := httptest.NewRequest("GET", "/xrpc/com.atproto.sync.getRepo?did="+did.String()+"&since=3jqfcqzm3fo2j", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != 400 || !strings.Contains(w.Body.String(), "Unsupported") {
		t.Fatalf("since: %d %q", w.Code, w.Body.String())
	}
}
