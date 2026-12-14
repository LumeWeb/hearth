package preferences

import (
	"context"
	"encoding/json"
	"errors"
	hearth "go.lumeweb.com/hearth/core"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/bluesky-social/indigo/atproto/syntax"
)

type privatePreferenceFile struct {
	mu   sync.Mutex
	path string
}

func (s *privatePreferenceFile) Load(_ context.Context, _ syntax.DID) ([]json.RawMessage, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, e := os.ReadFile(s.path)
	if errors.Is(e, os.ErrNotExist) {
		return nil, nil
	}
	if e != nil {
		return nil, e
	}
	var items []json.RawMessage
	e = json.Unmarshal(b, &items)
	return items, e
}
func (s *privatePreferenceFile) Replace(_ context.Context, _ syntax.DID, items []json.RawMessage) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	b, e := json.Marshal(items)
	if e != nil {
		return e
	}
	return os.WriteFile(s.path, b, 0600)
}

type preferenceGrant struct {
	allow bool
	calls int
}

func (g *preferenceGrant) AuthorizePreferences(context.Context, hearth.Principal, syntax.DID) error {
	g.calls++
	if !g.allow {
		return hearth.ErrDenied
	}
	return nil
}

func TestPreferencesRemainPrivateAndReopenIndependentlyOfSignedRecords(t *testing.T) {
	ctx := context.Background()
	did := syntax.DID("did:example:alice")
	state := &privatePreferenceFile{path: filepath.Join(t.TempDir(), "private.json")}
	grant := &preferenceGrant{allow: true}
	service, err := NewPreferences(did, state, grant)
	if err != nil {
		t.Fatal(err)
	}
	owner := hearth.Principal{Subject: did, Proof: "session"}
	initial, err := service.Load(ctx, owner)
	if err != nil || initial == nil || len(initial) != 0 {
		t.Fatalf("empty preference view: %v %#v", err, initial)
	}
	values := []json.RawMessage{json.RawMessage(`{"$type":"app.bsky.actor.defs#savedFeedsPref","pinned":["a"],"unknown":true}`)}
	if err = service.Replace(ctx, owner, values); err != nil {
		t.Fatal(err)
	}
	values[0][3] = 'X'
	reopened, err := NewPreferences(did, &privatePreferenceFile{path: state.path}, grant)
	if err != nil {
		t.Fatal(err)
	}
	got, err := reopened.Load(ctx, owner)
	if err != nil || len(got) != 1 || !json.Valid(got[0]) {
		t.Fatalf("reopen failed: %q %v", got, err)
	}
	got[0][3] = 'X'
	again, err := reopened.Load(ctx, owner)
	if err != nil || !json.Valid(again[0]) {
		t.Fatalf("state alias leaked: %q %v", again, err)
	}
	if err = service.Replace(ctx, owner, nil); !errors.Is(err, hearth.ErrInvalid) {
		t.Fatalf("nil is not clear: %v", err)
	}
	if err = service.Replace(ctx, owner, []json.RawMessage{}); err != nil {
		t.Fatal(err)
	}
	got, err = reopened.Load(ctx, owner)
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("clear: %v %#v", err, got)
	}
	if err = service.Replace(ctx, owner, []json.RawMessage{json.RawMessage(`{"$type":"x"}`), json.RawMessage(`[]`)}); !errors.Is(err, hearth.ErrInvalid) {
		t.Fatalf("untyped private object accepted: %v", err)
	}
	if _, err = service.Load(ctx, hearth.Principal{Subject: "did:example:other", Proof: "session"}); !errors.Is(err, hearth.ErrDenied) {
		t.Fatalf("foreign actor read: %v", err)
	}
	grant.allow = false
	if _, err = reopened.Load(ctx, owner); !errors.Is(err, hearth.ErrDenied) {
		t.Fatalf("revoked read: %v", err)
	}
	if err = reopened.Replace(ctx, owner, []json.RawMessage{}); !errors.Is(err, hearth.ErrDenied) {
		t.Fatalf("revoked write: %v", err)
	}
	if grant.calls < 7 {
		t.Fatalf("policy not renewed on each private operation: %d", grant.calls)
	}
}
