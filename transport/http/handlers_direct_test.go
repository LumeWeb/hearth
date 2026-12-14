package http

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	"go.lumeweb.com/hearth/core"
	"go.lumeweb.com/hearth/hostidentity"
	"go.lumeweb.com/hearth/legacyauth"
)

func directDID(t *testing.T) syntax.DID {
	t.Helper()
	did, err := syntax.ParseDID("did:example:alice")
	if err != nil {
		t.Fatal(err)
	}
	return did
}

const directCredentialValue = "fixture-credential-value"

func directHandle(t *testing.T) string {
	t.Helper()
	handle, err := syntax.ParseHandle("alice.example.com")
	if err != nil {
		t.Fatal(err)
	}
	return handle.String()
}

func TestTransportHandlerConstructorsRejectMissingDependencies(t *testing.T) {
	did := directDID(t)
	handle := directHandle(t)
	cases := []struct {
		name string
		new  func() error
	}{
		{"blob", func() error { _, err := NewBlobHandler(did, nil, nil); return err }},
		{"discovery", func() error {
			_, err := NewDiscoveryHandler(hostidentity.HostedIdentity{}, did, nil, nil, nil)
			return err
		}},
		{"admission", func() error { _, err := NewAdmissionHandler(nil); return err }},
		{"import", func() error { _, err := NewImportHandler(nil, nil, cid.Undef); return err }},
		{"plc", func() error { _, err := NewPLCHandler(did, nil, nil, nil); return err }},
		{"preferences", func() error { _, err := NewPreferencesHandler(nil, nil); return err }},
		{"app password", func() error { _, err := NewAppPasswordHandler(nil); return err }},
		{"lifecycle", func() error { _, err := NewLifecycleHandler(nil, nil); return err }},
		{"account status", func() error { _, err := NewAccountStatusHandler(nil, nil); return err }},
		{"appview", func() error { _, err := NewAppViewHandler(nil, nil); return err }},
		{"service auth", func() error { _, err := NewServiceAuthHandler(nil, nil); return err }},
		{"migration identity", func() error { _, err := NewMigrationIdentityHandler(nil, nil); return err }},
		{"record", func() error { _, err := NewRecordHandler(did, handle, nil, nil); return err }},
		{"session", func() error { _, err := NewSessionHandler(did, handle, nil, nil); return err }},
		{"sync", func() error { _, err := NewSyncHandler(did, nil); return err }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := tc.new(); !errors.Is(err, core.ErrInvalid) {
				t.Fatalf("constructor error = %v, want ErrInvalid", err)
			}
		})
	}
}

func TestTransportHandlersRejectUnknownRoutes(t *testing.T) {
	cases := []struct {
		name    string
		handler http.Handler
	}{
		{"blob", &BlobHandler{}},
		{"discovery", &DiscoveryHandler{}},
		{"admission", &AdmissionHandler{}},
		{"import", &ImportHandler{}},
		{"plc", &PLCHandler{}},
		{"preferences", &PreferencesHandler{}},
		{"app password", &AppPasswordHandler{sessions: &SessionHandler{}}},
		{"lifecycle", &LifecycleHandler{}},
		{"account status", &AccountStatusHandler{service: new(core.AccountStatusService)}},
		{"appview", &AppViewHandler{}},
		{"service auth", &ServiceAuthHandler{}},
		{"migration identity", &MigrationIdentityHandler{}},
		{"record", &RecordHandler{}},
		{"session", &SessionHandler{}},
		{"sync", &SyncHandler{}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", "/not-a-route", nil)
			w := httptest.NewRecorder()
			tc.handler.ServeHTTP(w, r)
			if w.Code != http.StatusNotFound {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}
}

func TestAdmissionHandlerMountedCreateAccount(t *testing.T) {
	var got AccountAdmissionInput
	handler, err := NewAdmissionHandler(func(_ context.Context, in AccountAdmissionInput, proof string) (legacyauth.TokenPair, error) {
		got = in
		if proof != "proof" {
			t.Fatalf("proof = %q", proof)
		}
		return legacyauth.TokenPair{AccessJWT: "access", RefreshJWT: "refresh"}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	body := fmt.Sprintf(`{"did":"did:example:alice","handle":"alice.example.com","password":%q}`, directCredentialValue)
	r := httptest.NewRequest("POST", "/xrpc/com.atproto.server.createAccount", strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer proof")
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != 200 || got.DID != "did:example:alice" || !strings.Contains(w.Body.String(), `"access"`) {
		t.Fatalf("status=%d input=%+v body=%s", w.Code, got, w.Body.String())
	}
}

func TestRecordHandlerMountedGetRecord(t *testing.T) {
	did := directDID(t)
	handle := directHandle(t)
	id, err := cid.NewPrefixV1(cid.DagCBOR, 0x12).Sum([]byte("record"))
	if err != nil {
		t.Fatal(err)
	}
	handler := &RecordHandler{
		did:    did,
		handle: handle,
		source: directRecordSource{view: core.RecordView{Path: "app.bsky.feed.post/3jqfcqzm3fo2j", CID: id, JSON: []byte(`{"text":"mounted"}`)}},
	}
	values := url.Values{}
	values.Set("repo", did.String())
	values.Set("collection", "app.bsky.feed.post")
	values.Set("rkey", "3jqfcqzm3fo2j")
	r := httptest.NewRequest("GET", "/xrpc/com.atproto.repo.getRecord?"+values.Encode(), nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"at://did:example:alice/app.bsky.feed.post/3jqfcqzm3fo2j"`) {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
}

func TestRecordHandlerAcceptsMixedCaseHandle(t *testing.T) {
	did := directDID(t)
	handle := directHandle(t)
	id, err := cid.NewPrefixV1(cid.DagCBOR, 0x12).Sum([]byte("record"))
	if err != nil {
		t.Fatal(err)
	}
	handler := &RecordHandler{
		did:    did,
		handle: handle,
		source: directRecordSource{view: core.RecordView{Path: "app.bsky.feed.post/3jqfcqzm3fo2j", CID: id, JSON: []byte(`{"text":"mounted"}`)}},
	}
	values := url.Values{}
	values.Set("repo", "Alice.Example.com")
	values.Set("collection", "app.bsky.feed.post")
	values.Set("rkey", "3jqfcqzm3fo2j")
	r := httptest.NewRequest("GET", "/xrpc/com.atproto.repo.getRecord?"+values.Encode(), nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != 200 {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
}

type directRecordSource struct {
	view core.RecordView
}

func (s directRecordSource) Get(context.Context, core.Principal, string) (core.RecordView, error) {
	return s.view, nil
}
func (s directRecordSource) List(context.Context, core.Principal, core.RecordQuery) (core.RecordPage, error) {
	return core.RecordPage{}, nil
}

func TestDiscoveryHandlerMountedDescribeServer(t *testing.T) {
	handler := &DiscoveryHandler{service: directDID(t)}
	r := httptest.NewRequest("GET", "/xrpc/com.atproto.server.describeServer", nil)
	w := httptest.NewRecorder()
	handler.ServeHTTP(w, r)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `"did:example:alice"`) {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
}

func directAuth(http.ResponseWriter, *http.Request) (core.Principal, error) {
	return core.Principal{Subject: "did:example:alice", Proof: "proof"}, nil
}

func TestRecordHandlerRejectsMalformedWriteRequestsBeforeStorage(t *testing.T) {
	did, handle := directDID(t), directHandle(t)
	handler := &RecordHandler{did: did, handle: handle, auth: directAuth}
	cases := []struct {
		name, path, body string
	}{
		{"malformed create", "/xrpc/com.atproto.repo.createRecord", "{"},
		{"wrong repo", "/xrpc/com.atproto.repo.createRecord", `{"repo":"did:example:bob","collection":"app.bsky.feed.post","record":{"$type":"app.bsky.feed.post"}}`},
		{"invalid validation", "/xrpc/com.atproto.repo.createRecord", `{"repo":"did:example:alice","collection":"app.bsky.feed.post","record":{"$type":"app.bsky.feed.post"},"validate":"nope"}`},
		{"create with swap record", "/xrpc/com.atproto.repo.createRecord", `{"repo":"did:example:alice","collection":"app.bsky.feed.post","record":{"$type":"app.bsky.feed.post"},"swapRecord":"bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}`},
		{"put without key", "/xrpc/com.atproto.repo.putRecord", `{"repo":"did:example:alice","collection":"app.bsky.feed.post","record":{"$type":"app.bsky.feed.post"}}`},
		{"delete without key", "/xrpc/com.atproto.repo.deleteRecord", `{"repo":"did:example:alice","collection":"app.bsky.feed.post"}`},
		{"missing record type", "/xrpc/com.atproto.repo.createRecord", `{"repo":"did:example:alice","collection":"app.bsky.feed.post","record":{}}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", tc.path, strings.NewReader(tc.body))
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}
}

type blockingBody struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingBody) Read([]byte) (int, error) {
	b.once.Do(func() { close(b.started) })
	<-b.release
	return 0, io.EOF
}

func (b *blockingBody) Close() error { return nil }

func TestRecordHandlerReadsBodyBeforeSerializingWrites(t *testing.T) {
	body := &blockingBody{started: make(chan struct{}), release: make(chan struct{})}
	handler := &RecordHandler{did: directDID(t), handle: directHandle(t), auth: directAuth}
	first := httptest.NewRequest("POST", "/xrpc/com.atproto.repo.createRecord", body)
	first.Header.Set("Content-Type", "application/json")
	firstDone := make(chan struct{})
	go func() {
		handler.ServeHTTP(httptest.NewRecorder(), first)
		close(firstDone)
	}()
	<-body.started
	defer func() {
		close(body.release)
		<-firstDone
	}()
	second := httptest.NewRequest("POST", "/xrpc/com.atproto.repo.createRecord", strings.NewReader(`{"repo":"did:example:bob","collection":"app.bsky.feed.post","record":{"$type":"app.bsky.feed.post"}}`))
	second.Header.Set("Content-Type", "application/json")
	secondDone := make(chan struct{})
	w := httptest.NewRecorder()
	go func() {
		handler.ServeHTTP(w, second)
		close(secondDone)
	}()
	select {
	case <-secondDone:
		if w.Code != http.StatusBadRequest {
			t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second write waited for the first request body")
	}
}

func TestRecordHandlerReportsForeignRepoAsRepoNotFound(t *testing.T) {
	handler := &RecordHandler{did: directDID(t), handle: directHandle(t), auth: directAuth}
	cases := []struct{ name, path, body string }{
		{"create", "/xrpc/com.atproto.repo.createRecord", `{"repo":"did:example:bob","collection":"app.bsky.feed.post","record":{"$type":"app.bsky.feed.post"}}`},
		{"apply", "/xrpc/com.atproto.repo.applyWrites", `{"repo":"did:example:bob","writes":[]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", tc.path, strings.NewReader(tc.body))
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "RepoNotFound") {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}
}

func TestRecordHandlerRejectsMalformedApplyRequestsBeforeStorage(t *testing.T) {
	handler := &RecordHandler{did: directDID(t), handle: directHandle(t), auth: directAuth}
	cases := []struct{ name, body string }{
		{"malformed", "{"},
		{"missing writes", `{"repo":"did:example:alice"}`},
		{"too many writes", `{"repo":"did:example:alice","writes":[` + strings.Repeat(`{},`, 201) + `{}]}`},
		{"wrong repo", `{"repo":"did:example:bob","writes":[]}`},
		{"invalid validation", `{"repo":"did:example:alice","writes":[],"validate":"nope"}`},
		{"invalid swap", `{"repo":"did:example:alice","writes":[],"swapCommit":"nope"}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/xrpc/com.atproto.repo.applyWrites", strings.NewReader(tc.body))
			r.Header.Set("Content-Type", "application/json")
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}
}

func TestBlobHandlerRejectsMalformedListRequestsBeforeStorage(t *testing.T) {
	handler := &BlobHandler{did: directDID(t), auth: directAuth}
	cases := []struct{ name, target string }{
		{"missing did", "/xrpc/com.atproto.sync.listBlobs"},
		{"wrong did", "/xrpc/com.atproto.sync.listBlobs?did=did:example:bob"},
		{"since unsupported", "/xrpc/com.atproto.sync.listBlobs?did=did:example:alice&since=3jqfcqzm3fo2j"},
		{"limit above cap", "/xrpc/com.atproto.sync.listBlobs?did=did:example:alice&limit=1001"},
		{"get blob wrong did", "/xrpc/com.atproto.sync.getBlob?did=did:example:bob&cid=bafyreiaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
		{"get blob invalid cid", "/xrpc/com.atproto.sync.getBlob?did=did:example:alice&cid=nope"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", tc.target, nil)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != http.StatusBadRequest {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}
}

func TestDiscoveryHandlerRejectsMalformedStatusAndResolveRequests(t *testing.T) {
	did := directDID(t)
	handle, err := syntax.ParseHandle(directHandle(t))
	if err != nil {
		t.Fatal(err)
	}
	handler := &DiscoveryHandler{claim: hostidentity.HostedIdentity{DID: did, Handle: handle}, service: did}
	cases := []struct{ name, target string }{
		{"status missing did", "/xrpc/com.atproto.sync.getRepoStatus"},
		{"status invalid did", "/xrpc/com.atproto.sync.getRepoStatus?did=nope"},
		{"status wrong did", "/xrpc/com.atproto.sync.getRepoStatus?did=did:example:bob"},
		{"resolve missing handle", "/xrpc/com.atproto.identity.resolveHandle"},
		{"resolve invalid handle", "/xrpc/com.atproto.identity.resolveHandle?handle=not_a_handle"},
		{"describe missing repo", "/xrpc/com.atproto.repo.describeRepo"},
		{"describe invalid repo", "/xrpc/com.atproto.repo.describeRepo?repo=not_a_handle"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest("GET", tc.target, nil)
			w := httptest.NewRecorder()
			handler.ServeHTTP(w, r)
			if w.Code != http.StatusBadRequest && w.Code != http.StatusForbidden {
				t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}
}

type directPLCSigner struct{}

func (directPLCSigner) RequestPLCSignature(context.Context, core.Principal) error { return nil }
func (directPLCSigner) SignPLC(context.Context, core.Principal, json.RawMessage) (json.RawMessage, error) {
	return nil, nil
}

func TestHandlersMountTheirKnownXRPCRoutes(t *testing.T) {
	did, handle := directDID(t), directHandle(t)
	errAuth := func(http.ResponseWriter, *http.Request) (core.Principal, error) {
		return core.Principal{}, core.ErrDenied
	}
	errPrincipalAuth := func(*http.Request) (core.Principal, error) {
		return core.Principal{}, core.ErrDenied
	}
	handlers := []struct {
		name    string
		handler http.Handler
		method  string
		target  string
	}{
		{"plc", &PLCHandler{actor: did, signer: directPLCSigner{}, authenticate: errPrincipalAuth}, "POST", "/xrpc/com.atproto.identity.requestPlcOperationSignature"},
		{"session", &SessionHandler{actor: did, handle: handle}, "GET", "/xrpc/com.atproto.server.getSession"},
		{"preferences", &PreferencesHandler{auth: errAuth}, "GET", "/xrpc/app.bsky.actor.getPreferences"},
		{"app password", &AppPasswordHandler{sessions: &SessionHandler{}}, "GET", "/xrpc/com.atproto.server.listAppPasswords"},
		{"lifecycle", &LifecycleHandler{auth: errPrincipalAuth}, "POST", "/xrpc/com.atproto.server.deactivateAccount"},
		{"account status", &AccountStatusHandler{service: new(core.AccountStatusService), auth: errPrincipalAuth}, "GET", "/xrpc/com.atproto.server.checkAccountStatus"},
		{"appview", &AppViewHandler{authenticate: errAuth}, "GET", "/xrpc/app.bsky.feed.getTimeline"},
		{"service auth", &ServiceAuthHandler{auth: errPrincipalAuth}, "GET", "/xrpc/com.atproto.server.getServiceAuth?aud=did:example:bob&lxm=com.atproto.server.createAccount"},
		{"migration identity", &MigrationIdentityHandler{auth: errPrincipalAuth}, "GET", "/xrpc/com.atproto.identity.getRecommendedDidCredentials"},
		{"sync", &SyncHandler{did: did}, "GET", "/xrpc/com.atproto.sync.getRepo?did=did:example:alice&since=3jqfcqzm3fo2j"},
		{"blob upload", &BlobHandler{did: did, auth: errAuth}, "POST", "/xrpc/com.atproto.repo.uploadBlob"},
	}
	for _, tc := range handlers {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(tc.method, tc.target, nil)
			w := httptest.NewRecorder()
			tc.handler.ServeHTTP(w, r)
			if w.Code == http.StatusNotFound {
				t.Fatalf("known route not mounted: status=%d body=%s", w.Code, w.Body.String())
			}
		})
	}
}
