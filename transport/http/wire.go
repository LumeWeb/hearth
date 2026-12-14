package http

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	"go.lumeweb.com/hearth/core"
)

func decodeBoundedRequest(w http.ResponseWriter, r *http.Request, out any, limit int64) error {
	media, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || media != "application/json" || r.Body == nil {
		return core.ErrInvalid
	}
	raw, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return core.ErrInvalid
	}
	if int64(len(raw)) > limit {
		return core.ErrTooLarge
	}
	if core.CheckObjectJSON(raw, 16) != nil {
		return core.ErrInvalid
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(out) != nil {
		return core.ErrInvalid
	}
	var extra any
	if decoder.Decode(&extra) != io.EOF {
		return core.ErrInvalid
	}
	return nil
}
func decodeRequest(w http.ResponseWriter, r *http.Request, out any) error {
	return decodeBoundedRequest(w, r, out, 4096)
}
func recordQuery(r *http.Request, required []string, optional ...string) (url.Values, error) {
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, core.ErrInvalid
	}
	allowed := map[string]bool{}
	for _, key := range required {
		allowed[key] = true
		if len(q[key]) != 1 || q.Get(key) == "" {
			return nil, core.ErrInvalid
		}
	}
	for _, key := range optional {
		allowed[key] = true
	}
	for name, values := range q {
		if !allowed[name] || len(values) != 1 {
			return nil, core.ErrInvalid
		}
	}
	return q, nil
}
func parseRecordPath(collection, key string) (string, error) {
	if _, err := syntax.ParseNSID(collection); err != nil {
		return "", core.ErrInvalid
	}
	if _, err := syntax.ParseRecordKey(key); err != nil {
		return "", core.ErrInvalid
	}
	path := collection + "/" + key
	if _, _, err := syntax.ParseRepoPath(path); err != nil {
		return "", core.ErrInvalid
	}
	return path, nil
}
func parseRecordCID(raw string) (cid.Cid, error) {
	id, err := cid.Decode(raw)
	if err != nil || !id.Defined() || id.Version() != 1 {
		return cid.Undef, core.ErrInvalid
	}
	return id, nil
}
func optionalCID(raw json.RawMessage, allowNull bool) (*cid.Cid, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) && allowNull {
		empty := cid.Undef
		return &empty, nil
	}
	var text string
	if json.Unmarshal(raw, &text) != nil {
		return nil, core.ErrInvalid
	}
	id, err := parseRecordCID(text)
	if err != nil {
		return nil, err
	}
	return &id, nil
}
func wireValidation(raw json.RawMessage) (core.ValidationMode, error) {
	if len(raw) == 0 {
		return core.ValidationDefault, nil
	}
	var required bool
	if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || json.Unmarshal(raw, &required) != nil {
		return 0, core.ErrInvalid
	}
	if required {
		return core.ValidationRequired, nil
	}
	return core.ValidationDisabled, nil
}
func nextRevision(current syntax.TID) (syntax.TID, error) {
	var random [2]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	if current.Integer() >= ^uint64(0)-1 {
		return "", core.ErrInvalid
	}
	candidate := syntax.NewTID(time.Now().UTC().UnixMicro(), uint(random[0])<<8|uint(random[1]))
	if candidate <= current {
		candidate = syntax.NewTIDFromInteger(current.Integer() + 1)
	}
	if candidate <= current {
		return "", core.ErrInvalid
	}
	return candidate, nil
}
func requestID() (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw[:]), nil
}
func respondRecordError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, core.ErrNotFound):
		respondJSON(w, 404, map[string]string{"error": "RecordNotFound"})
	case errors.Is(err, core.ErrConflict):
		respondJSON(w, 400, map[string]string{"error": "InvalidSwap"})
	case errors.Is(err, core.ErrTooLarge):
		respondJSON(w, 413, map[string]string{"error": "TooLarge"})
	case errors.Is(err, core.ErrSchemaUnknown):
		respondJSON(w, 400, map[string]string{"error": "InvalidRequest"})
	default:
		respondError(w, err)
	}
}
func requireMethod(w http.ResponseWriter, r *http.Request, method string) bool {
	if applyCORS(w, r) {
		return false
	}
	if r.Method == method {
		return true
	}
	w.Header().Set("Allow", method)
	respondJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "MethodNotAllowed"})
	return false
}
func parseBoundedInt(q url.Values, name string, lower, upper, defaultValue int) (int, error) {
	if !q.Has(name) {
		return defaultValue, nil
	}
	n, err := strconv.Atoi(q.Get(name))
	if err != nil || n < lower || n > upper {
		return 0, core.ErrInvalid
	}
	return n, nil
}
