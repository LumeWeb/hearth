package http

import (
	"encoding/json"
	"errors"
	"net/http/httptest"
	"net/url"
	"testing"

	"github.com/ipfs/go-cid"
	"github.com/multiformats/go-multihash"
	"go.lumeweb.com/hearth/core"
)

func TestOptionalCIDAndValidationHelpers(t *testing.T) {
	id, err := cid.NewPrefixV1(cid.DagCBOR, multihash.SHA2_256).Sum([]byte("wire"))
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(id.String())
	parsed, err := optionalCID(raw, false)
	if err != nil || parsed == nil || !parsed.Equals(id) {
		t.Fatalf("optional cid: %v %v", parsed, err)
	}
	if value, err := optionalCID(nil, false); err != nil || value != nil {
		t.Fatalf("absent cid: %v %v", value, err)
	}
	if value, err := optionalCID(json.RawMessage("null"), true); err != nil || value == nil || value.Defined() {
		t.Fatalf("null cid: %v %v", value, err)
	}
	if _, err := optionalCID(json.RawMessage("null"), false); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("null without allowance: %v", err)
	}
	if _, err := optionalCID(json.RawMessage(`"nope"`), false); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("bad cid: %v", err)
	}
	for _, tc := range []struct {
		raw  json.RawMessage
		want core.ValidationMode
		ok   bool
	}{
		{nil, core.ValidationDefault, true},
		{json.RawMessage("true"), core.ValidationRequired, true},
		{json.RawMessage("false"), core.ValidationDisabled, true},
		{json.RawMessage("null"), 0, false},
		{json.RawMessage(`"true"`), 0, false},
	} {
		got, err := wireValidation(tc.raw)
		if tc.ok && (err != nil || got != tc.want) {
			t.Fatalf("validation %s: %v %v", tc.raw, got, err)
		}
		if !tc.ok && !errors.Is(err, core.ErrInvalid) {
			t.Fatalf("validation %s accepted", tc.raw)
		}
	}
	if id, err := requestID(); err != nil || len(id) != 32 {
		t.Fatalf("request id %q %v", id, err)
	}
	q := url.Values{"limit": []string{"7"}}
	if got, err := parseBoundedInt(q, "limit", 1, 10, 0); err != nil || got != 7 {
		t.Fatalf("bounded int: %d %v", got, err)
	}
	if _, err := parseBoundedInt(url.Values{"limit": []string{"11"}}, "limit", 1, 10, 0); !errors.Is(err, core.ErrInvalid) {
		t.Fatalf("bounded int cap: %v", err)
	}
}

func TestRespondRecordErrorMappings(t *testing.T) {
	cases := []struct {
		err  error
		code int
	}{
		{core.ErrNotFound, 404},
		{core.ErrConflict, 400},
		{core.ErrTooLarge, 413},
		{core.ErrSchemaUnknown, 400},
		{core.ErrInvalid, 400},
	}
	for _, tc := range cases {
		w := httptest.NewRecorder()
		respondRecordError(w, tc.err)
		if w.Code != tc.code {
			t.Fatalf("%v -> %d, want %d", tc.err, w.Code, tc.code)
		}
	}
}
