package http

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"go.lumeweb.com/hearth/core"
)

func importTestHandler(t *testing.T, maxBytes int64, seen *int) *ImportHandler {
	t.Helper()
	importer := func(_ context.Context, _ core.Principal, in core.ImportInput) (core.ImportReceipt, error) {
		wire, err := io.ReadAll(in.CAR)
		if err != nil {
			return core.ImportReceipt{}, err
		}
		if int64(len(wire)) != in.ContentLength {
			t.Errorf("content length %d, wire %d", in.ContentLength, len(wire))
		}
		*seen++
		return core.ImportReceipt{}, nil
	}
	auth := func(*http.Request) (core.Principal, error) {
		return core.Principal{Subject: "did:example:alice", Proof: "test"}, nil
	}
	h, err := NewImportHandlerWithLimit(importer, auth, wireCID(t), maxBytes)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

func importRequest(body []byte) *http.Request {
	r := httptest.NewRequest(http.MethodPost, "/xrpc/com.atproto.repo.importRepo", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/vnd.ipld.car")
	return r
}

func TestImportHandlerHonorsConfiguredLimit(t *testing.T) {
	seen := 0
	h := importTestHandler(t, 16, &seen)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, importRequest(make([]byte, 16)))
	if w.Code != http.StatusOK || seen != 1 {
		t.Fatalf("exact limit: status=%d seen=%d", w.Code, seen)
	}

	w = httptest.NewRecorder()
	h.ServeHTTP(w, importRequest(make([]byte, 17)))
	if w.Code != http.StatusRequestEntityTooLarge || seen != 1 {
		t.Fatalf("over limit: status=%d seen=%d body=%s", w.Code, seen, w.Body.String())
	}

	if err := h.SetMaxBytes(32); err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	h.ServeHTTP(w, importRequest(make([]byte, 17)))
	if w.Code != http.StatusOK || seen != 2 {
		t.Fatalf("raised limit: status=%d seen=%d", w.Code, seen)
	}
}

func TestImportHandlerAcceptsPastLegacy16MiB(t *testing.T) {
	seen := 0
	h := importTestHandler(t, 0, &seen)
	body := make([]byte, 17<<20)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, importRequest(body))
	if w.Code != http.StatusOK || seen != 1 {
		t.Fatalf("17 MiB CAR: status=%d seen=%d body=%s", w.Code, seen, w.Body.String())
	}
}

func TestImportHandlerLimitFromRepositoryLimits(t *testing.T) {
	seen := 0
	h := importTestHandler(t, 1, &seen)
	if err := h.SetMaxBytesFromLimits(core.Limits{MaxImportBytes: 8 << 20}); err != nil {
		t.Fatal(err)
	}
	if got := h.maxImportBytes(); got != 8<<20 {
		t.Fatalf("limit = %d", got)
	}
}
