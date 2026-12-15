package http

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"go.lumeweb.com/hearth/core"
	"go.lumeweb.com/hearth/legacyauth"
)

type appPasswordLifecycle struct{}

func (appPasswordLifecycle) Status(context.Context) (core.AccountPhase, error) {
	return core.AccountActive, nil
}
func (appPasswordLifecycle) Transition(context.Context, core.AccountPhase, core.AccountPhase) error {
	return nil
}

func TestAppPasswordHandlerAllowsPrivilegedIssueAndAppManagement(t *testing.T) {
	ctx := context.Background()
	key, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	public, err := key.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	did := directDID(t)
	handle := directHandle(t)
	binding := legacyauth.Binding{Actor: did, Service: "did:example:pds", RepoPublicKey: public.DIDKey()}
	store, err := legacyauth.NewMemoryStore(binding)
	if err != nil {
		t.Fatal(err)
	}
	authority, err := legacyauth.New(legacyauth.Config{Binding: binding, Store: store, Handle: handle})
	if err != nil {
		t.Fatal(err)
	}
	if err = authority.Initialize(ctx, directCredentialValue); err != nil {
		t.Fatal(err)
	}
	sessions, err := NewSessionHandler(did, handle, authority, appPasswordLifecycle{})
	if err != nil {
		t.Fatal(err)
	}
	handler, err := NewAppPasswordHandler(sessions)
	if err != nil {
		t.Fatal(err)
	}
	owner, err := authority.LoginOwner(ctx, handle, directCredentialValue)
	if err != nil {
		t.Fatal(err)
	}
	call := func(method, path, token, body string) *httptest.ResponseRecorder {
		var request *http.Request
		if body == "" {
			request = httptest.NewRequest(method, path, nil)
		} else {
			request = httptest.NewRequest(method, path, strings.NewReader(body))
			request.Header.Set("Content-Type", "application/json")
		}
		if token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	issue := func(name string, privileged bool) legacyauth.AppPassword {
		t.Helper()
		body := `{"name":"` + name + `"}`
		if privileged {
			body = `{"name":"` + name + `","privileged":true}`
		}
		response := call(http.MethodPost, "/xrpc/com.atproto.server.createAppPassword", owner.AccessJWT, body)
		if response.Code != http.StatusOK {
			t.Fatalf("create %q: status=%d body=%s", name, response.Code, response.Body)
		}
		var issued legacyauth.AppPassword
		if err = json.Unmarshal(response.Body.Bytes(), &issued); err != nil {
			t.Fatal(err)
		}
		return issued
	}
	normal := issue("client", false)
	privileged := issue("privileged", true)
	if normal.Privileged || !privileged.Privileged {
		t.Fatalf("create flags: normal=%v privileged=%v", normal.Privileged, privileged.Privileged)
	}
	normalPair, err := authority.Login(ctx, handle, normal.Password)
	if err != nil {
		t.Fatal(err)
	}
	privilegedPair, err := authority.Login(ctx, handle, privileged.Password)
	if err != nil {
		t.Fatal(err)
	}
	list := call(http.MethodGet, "/xrpc/com.atproto.server.listAppPasswords", normalPair.AccessJWT, "")
	if list.Code != http.StatusOK {
		t.Fatalf("list as app: status=%d body=%s", list.Code, list.Body)
	}
	var listed struct {
		Passwords []legacyauth.AppDescriptor `json:"passwords"`
	}
	if err = json.Unmarshal(list.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	byName := map[string]legacyauth.AppDescriptor{}
	for _, app := range listed.Passwords {
		byName[app.Name] = app
	}
	if len(listed.Passwords) != 2 || byName["client"].Privileged || !byName["privileged"].Privileged {
		t.Fatalf("listed passwords: %+v", listed.Passwords)
	}
	for name, token := range map[string]string{"normal": normalPair.AccessJWT, "privileged": privilegedPair.AccessJWT} {
		if response := call(http.MethodPost, "/xrpc/com.atproto.server.createAppPassword", token, `{"name":"forbidden"}`); response.Code != http.StatusForbidden {
			t.Fatalf("%s app created an app password: status=%d body=%s", name, response.Code, response.Body)
		}
	}
	if response := call(http.MethodPost, "/xrpc/com.atproto.server.revokeAppPassword", privilegedPair.AccessJWT, `{"name":"client"}`); response.Code != http.StatusOK {
		t.Fatalf("revoke as privileged app: status=%d body=%s", response.Code, response.Body)
	}
	if _, err = authority.Login(ctx, handle, normal.Password); err == nil {
		t.Fatal("revoked app password still logs in")
	}
}
