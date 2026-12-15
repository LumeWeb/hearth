// Package legacyauth is an optional private credential authority. It owns no
// repository records, private preferences, OAuth grants or event delivery.
package legacyauth

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
)

const (
	MaxSnapshotBytes = 256 << 10
	MaxAppPasswords  = 32
	MaxSessions      = 128
)

var (
	ErrCorrupt  = errors.New("legacyauth: invalid state")
	ErrConflict = errors.New("legacyauth: state conflict")
	ErrCapacity = errors.New("legacyauth: state capacity")
	ErrOverflow = errors.New("legacyauth: revision overflow")
	ErrClock    = errors.New("legacyauth: clock regressed")
)

const (
	classOwner         = "owner"
	classApp           = "app"
	classAppPrivileged = "appPrivileged"
)

type Binding struct {
	Actor, Service syntax.DID
	RepoPublicKey  string
}

// Snapshot is immutable, comparable and redacted. Its Bytes are private
// secrets; neither logs nor event delivery may expose them.
type Snapshot struct{ encoded string }

func (s Snapshot) Bytes() []byte  { return []byte(s.encoded) }
func (s Snapshot) IsAbsent() bool { return s.encoded == "" }
func (Snapshot) String() string   { return "legacyauth.Snapshot[redacted]" }
func (Snapshot) GoString() string { return "legacyauth.Snapshot[redacted]" }

type StateStore interface {
	Load(context.Context) (Snapshot, error)
	CompareAndSwap(context.Context, Snapshot, Snapshot) error
}

type state struct {
	Version                          int
	Binding                          Binding
	Revision                         uint64
	Epoch                            string
	LastTime                         int64
	OwnerVerifier, JWTKey, AppMACKey string
	RateWindow                       int64
	Attempts                         int
	Apps                             []appRecord
	Sessions                         []sessionRecord
}
type appRecord struct {
	ID, Name           string
	CreatedAt          int64
	VerifierMAC, Class string
}
type sessionRecord struct {
	SID, AccessJTI, RefreshJTI          string
	IssuedAt, AccessUntil, RefreshUntil int64
	Class, AppID                        string
}

func validBinding(b Binding) bool {
	for _, did := range []syntax.DID{b.Actor, b.Service} {
		if len(did) > 2048 {
			return false
		}
		if _, err := syntax.ParseDID(did.String()); err != nil {
			return false
		}
	}
	if len(b.RepoPublicKey) > 512 {
		return false
	}
	key, err := atcrypto.ParsePublicDIDKey(b.RepoPublicKey)
	if err != nil || key.DIDKey() != b.RepoPublicKey {
		return false
	}
	switch key.(type) {
	case *atcrypto.PublicKeyK256, *atcrypto.PublicKeyP256:
		return true
	}
	return false
}
func fixed(value string, n int, nonzero bool) bool {
	if len(value) != (n*8+5)/6 {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == n && base64.RawURLEncoding.EncodeToString(decoded) == value && (!nonzero || !bytes.Equal(decoded, make([]byte, n)))
}
func appClass(privileged bool) string {
	if privileged {
		return classAppPrivileged
	}
	return classApp
}
func validAppClass(class string) bool {
	return class == classApp || class == classAppPrivileged
}
func validName(name string) bool {
	if len(name) < 1 || len(name) > 64 || !utf8.ValidString(name) || strings.TrimSpace(name) != name {
		return false
	}
	for _, r := range name {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}
func validHash(h string) bool {
	if len(h) != 60 || !strings.HasPrefix(h, "$2a$10$") && !strings.HasPrefix(h, "$2b$10$") && !strings.HasPrefix(h, "$2y$10$") {
		return false
	}
	for _, r := range h[7:] {
		if !strings.ContainsRune("./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", r) {
			return false
		}
	}
	return true
}

// scanJSON checks exact field names, duplicate keys and depth before ordinary
// decoding. It bounds arrays without allocating a map of arbitrary values.
func scanJSON(dec *json.Decoder, kind string, depth int) error {
	if depth > 8 {
		return ErrCorrupt
	}
	value, err := dec.Token()
	if err != nil {
		return ErrCorrupt
	}
	objects := map[string]map[string]string{
		"state":   {"Version": "number", "Binding": "binding", "Revision": "number", "Epoch": "string", "LastTime": "number", "OwnerVerifier": "string", "JWTKey": "string", "AppMACKey": "string", "RateWindow": "number", "Attempts": "number", "Apps": "apps", "Sessions": "sessions"},
		"binding": {"Actor": "string", "Service": "string", "RepoPublicKey": "string"},
		"app":     {"ID": "string", "Name": "string", "CreatedAt": "number", "VerifierMAC": "string", "Class": "string"},
		"session": {"SID": "string", "AccessJTI": "string", "RefreshJTI": "string", "IssuedAt": "number", "AccessUntil": "number", "RefreshUntil": "number", "Class": "string", "AppID": "string"},
	}
	if kind == "string" {
		if _, ok := value.(string); ok {
			return nil
		}
		return ErrCorrupt
	}
	if kind == "number" {
		if _, ok := value.(json.Number); ok {
			return nil
		}
		return ErrCorrupt
	}
	if kind == "apps" || kind == "sessions" {
		if value != json.Delim('[') {
			return ErrCorrupt
		}
		limit, item := MaxAppPasswords, "app"
		if kind == "sessions" {
			limit, item = MaxSessions, "session"
		}
		count := 0
		for dec.More() {
			count++
			if count > limit {
				return ErrCapacity
			}
			if err = scanJSON(dec, item, depth+1); err != nil {
				return err
			}
		}
		end, err := dec.Token()
		if err != nil || end != json.Delim(']') {
			return ErrCorrupt
		}
		return nil
	}
	fields, ok := objects[kind]
	if !ok || value != json.Delim('{') {
		return ErrCorrupt
	}
	seen := make(map[string]bool, len(fields))
	for dec.More() {
		raw, err := dec.Token()
		if err != nil {
			return ErrCorrupt
		}
		name, ok := raw.(string)
		next := fields[name]
		if !ok || next == "" || seen[name] {
			return ErrCorrupt
		}
		seen[name] = true
		if err = scanJSON(dec, next, depth+1); err != nil {
			return err
		}
	}
	end, err := dec.Token()
	if err != nil || end != json.Delim('}') || len(seen) != len(fields) {
		return ErrCorrupt
	}
	return nil
}
func decode(snapshot Snapshot) (state, error) {
	var s state
	raw := snapshot.Bytes()
	if len(raw) == 0 || len(raw) > MaxSnapshotBytes || !utf8.Valid(raw) {
		return s, ErrCorrupt
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := scanJSON(dec, "state", 0); err != nil {
		return s, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return s, ErrCorrupt
	}
	if json.Unmarshal(raw, &s) != nil {
		return s, ErrCorrupt
	}
	if (s.Version != 1 && s.Version != 2) || s.Revision == 0 || !validBinding(s.Binding) || !fixed(s.Epoch, 16, true) || !fixed(s.JWTKey, 32, true) || !fixed(s.AppMACKey, 32, true) || s.JWTKey == s.AppMACKey || !validHash(s.OwnerVerifier) || s.LastTime <= 0 || s.LastTime > math.MaxInt64-86400 || s.RateWindow <= 0 || s.RateWindow > s.LastTime || s.Attempts < 0 || s.Attempts > 10 {
		return state{}, ErrCorrupt
	}
	apps, names := map[string]appRecord{}, map[string]bool{}
	privileged := false
	for _, app := range s.Apps {
		if !fixed(app.ID, 16, true) || !validName(app.Name) || app.CreatedAt <= 0 || app.CreatedAt > s.LastTime || !fixed(app.VerifierMAC, 32, false) || !validAppClass(app.Class) || names[app.Name] {
			return state{}, ErrCorrupt
		}
		if _, found := apps[app.ID]; found {
			return state{}, ErrCorrupt
		}
		apps[app.ID] = app
		names[app.Name] = true
		privileged = privileged || app.Class == classAppPrivileged
	}
	if s.Version == 1 && privileged {
		return state{}, ErrCorrupt
	}
	seenSessions, jtis := map[string]bool{}, map[string]bool{}
	for _, session := range s.Sessions {
		if !fixed(session.SID, 16, true) || !fixed(session.AccessJTI, 16, true) || !fixed(session.RefreshJTI, 16, true) || seenSessions[session.SID] || jtis[session.AccessJTI] || jtis[session.RefreshJTI] || session.AccessJTI == session.RefreshJTI || session.IssuedAt <= 0 || session.IssuedAt > s.LastTime || session.AccessUntil != session.IssuedAt+7200 || session.RefreshUntil != session.IssuedAt+86400 {
			return state{}, ErrCorrupt
		}
		if session.Class == classOwner {
			if session.AppID != "" {
				return state{}, ErrCorrupt
			}
		} else if validAppClass(session.Class) {
			app, found := apps[session.AppID]
			if !found || app.Class != session.Class {
				return state{}, ErrCorrupt
			}
		} else {
			return state{}, ErrCorrupt
		}
		seenSessions[session.SID] = true
		jtis[session.AccessJTI] = true
		jtis[session.RefreshJTI] = true
	}
	return s, nil
}
func DecodeSnapshot(raw []byte) (Snapshot, error) {
	snapshot := Snapshot{encoded: string(raw)}
	if _, err := decode(snapshot); err != nil {
		return Snapshot{}, err
	}
	return snapshot, nil
}
func (s Snapshot) ValidateBinding(binding Binding) error {
	if !validBinding(binding) {
		return ErrCorrupt
	}
	if s.IsAbsent() {
		return nil
	}
	decoded, err := decode(s)
	if err != nil {
		return err
	}
	if decoded.Binding != binding {
		return ErrCorrupt
	}
	return nil
}

// Replacement guards storage adapters against splicing credentials, changing
// bindings, resurrecting sessions and mutating retained app credentials.
func ValidateReplacement(binding Binding, old, next Snapshot) error {
	if err := old.ValidateBinding(binding); err != nil {
		return err
	}
	if next.IsAbsent() {
		return ErrCorrupt
	}
	if err := next.ValidateBinding(binding); err != nil {
		return err
	}
	future, _ := decode(next)
	if old.IsAbsent() {
		if future.Revision != 1 || future.Version != 1 {
			return ErrConflict
		}
		if len(future.Apps) != 0 || len(future.Sessions) != 0 || future.Attempts != 0 || future.RateWindow != future.LastTime {
			return ErrCorrupt
		}
		return nil
	}
	prior, _ := decode(old)
	if prior.Revision == math.MaxUint64 {
		return ErrOverflow
	}
	if future.Revision != prior.Revision+1 {
		return ErrConflict
	}
	if future.Version < prior.Version && future.Epoch == prior.Epoch {
		return ErrCorrupt
	}
	if future.LastTime < prior.LastTime {
		return ErrClock
	}
	if future.Epoch != prior.Epoch {
		if future.JWTKey == prior.JWTKey || future.AppMACKey == prior.AppMACKey || len(future.Apps) != 0 || len(future.Sessions) != 0 || future.Attempts != 0 || future.RateWindow != future.LastTime {
			return ErrCorrupt
		}
		return nil
	}
	if future.JWTKey != prior.JWTKey || future.AppMACKey != prior.AppMACKey || future.OwnerVerifier != prior.OwnerVerifier {
		return ErrCorrupt
	}
	if future.RateWindow == prior.RateWindow && future.Attempts+1 < prior.Attempts || future.RateWindow != prior.RateWindow && (future.RateWindow < prior.RateWindow || future.RateWindow-prior.RateWindow < 60) {
		return ErrCorrupt
	}
	previousApps := map[string]appRecord{}
	for _, a := range prior.Apps {
		previousApps[a.ID] = a
	}
	for _, a := range future.Apps {
		if was, found := previousApps[a.ID]; found && was != a {
			return ErrCorrupt
		}
	}
	previousSessions := map[string]sessionRecord{}
	for _, s := range prior.Sessions {
		previousSessions[s.SID] = s
	}
	for _, s := range future.Sessions {
		if was, found := previousSessions[s.SID]; found && was != s {
			return ErrCorrupt
		}
	}
	return nil
}
