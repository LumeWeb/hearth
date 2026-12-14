// Package oauth keeps OAuth grants, nonces and replay evidence in a separate
// private authority from signed content, legacy credentials and preferences.
package oauth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"

	"github.com/bluesky-social/indigo/atproto/syntax"
)

var (
	ErrCorrupt  = errors.New("oauth: invalid state")
	ErrConflict = errors.New("oauth: state conflict")
	ErrClock    = errors.New("oauth: clock regressed")
	ErrCapacity = errors.New("oauth: state capacity")
	ErrOverflow = errors.New("oauth: revision overflow")
)

const (
	MaxSnapshotBytes = 1 << 20
	maxReplay        = 4096
)

// Immutable comparable private snapshot. Zero is absent, not malformed;
// formatting must never reveal token hashes, nonces or browser sessions.
type Snapshot struct{ raw string }

func (s Snapshot) Bytes() []byte  { return []byte(s.raw) }
func (s Snapshot) IsAbsent() bool { return s.raw == "" }
func (Snapshot) String() string   { return "oauth.Snapshot[redacted]" }
func (Snapshot) GoString() string { return "oauth.Snapshot[redacted]" }

type nonceRecord struct {
	Value  string
	Issued int64
}
type noncePair struct {
	Current  nonceRecord
	Previous nonceRecord // Issued records when Previous was retired for grace checks.
}
type replayRecord struct {
	Hash  string
	Until int64
}
type state struct {
	Version       int
	Actor, Issuer string
	Revision      uint64
	Epoch         string
	LastTime      int64
	Nonces        [2]noncePair
	Replay        []replayRecord
	Service       *serviceState `json:",omitempty"`
}
type StateStore interface {
	Load(context.Context) (Snapshot, error)
	CompareAndSwap(context.Context, Snapshot, Snapshot) error
}

func canonicalOrigin(raw string) (string, error) {
	if len(raw) == 0 || len(raw) > 2048 {
		return "", ErrInvalidProof
	}
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.Opaque != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" || parsed.Path != "" && parsed.Path != "/" {
		return "", ErrInvalidProof
	}
	host := strings.ToLower(parsed.Hostname())
	for _, r := range host {
		if r < 33 || r > 126 {
			return "", ErrInvalidProof
		}
	}
	if strings.Contains(host, ":") {
		if net.ParseIP(host) == nil {
			return "", ErrInvalidProof
		}
		host = "[" + host + "]"
	}
	if port := parsed.Port(); port != "" {
		value, err := strconv.ParseUint(port, 10, 16)
		if err != nil || value == 0 {
			return "", ErrInvalidProof
		}
		if value != 443 {
			host += ":" + strconv.FormatUint(value, 10)
		}
	}
	return "https://" + host, nil
}
func originValid(raw string) bool {
	canonical, err := canonicalOrigin(raw)
	return err == nil && canonical == raw
}
func binding(actor syntax.DID, issuer string) error {
	did, err := syntax.ParseDID(actor.String())
	if err != nil || did != actor || len(actor) > 2048 || !originValid(issuer) {
		return ErrCorrupt
	}
	return nil
}
func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
func validDigest(value string) bool {
	if len(value) != 43 {
		return false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
	return err == nil && len(raw) == 32 && base64.RawURLEncoding.EncodeToString(raw) == value
}
func validNonce(n nonceRecord, now int64) bool {
	return n.Value == "" && n.Issued == 0 || validDigest(n.Value) && n.Issued > 0 && n.Issued <= now
}
func decode(snapshot Snapshot) (state, error) {
	var value state
	if snapshot.IsAbsent() || len(snapshot.raw) > MaxSnapshotBytes || json.Unmarshal([]byte(snapshot.raw), &value) != nil {
		return state{}, ErrCorrupt
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(canonical, []byte(snapshot.raw)) {
		return state{}, ErrCorrupt
	}
	if value.Version != 1 || value.Revision == 0 || binding(syntax.DID(value.Actor), value.Issuer) != nil || !validDigest(value.Epoch) || value.LastTime <= 0 || value.LastTime > math.MaxInt64-600 || len(value.Replay) > maxReplay {
		return state{}, ErrCorrupt
	}
	for _, pair := range value.Nonces {
		if !validNonce(pair.Current, value.LastTime) || !validNonce(pair.Previous, value.LastTime) || pair.Previous.Value != "" && (pair.Current.Value == "" || pair.Previous.Issued > pair.Current.Issued) {
			return state{}, ErrCorrupt
		}
	}
	seen := map[string]bool{}
	for _, entry := range value.Replay {
		if !validDigest(entry.Hash) || entry.Until <= 0 || entry.Until > value.LastTime+180 || seen[entry.Hash] {
			return state{}, ErrCorrupt
		}
		seen[entry.Hash] = true
	}
	if value.Service != nil {
		if err = validateService(value.Service, value.LastTime); err != nil {
			return state{}, err
		}
	}
	return value, nil
}
func encode(value state) (Snapshot, error) {
	raw, err := json.Marshal(value)
	if err != nil || len(raw) > MaxSnapshotBytes {
		return Snapshot{}, ErrCapacity
	}
	candidate := Snapshot{raw: string(raw)}
	if _, err = decode(candidate); err != nil {
		return Snapshot{}, err
	}
	return candidate, nil
}
func DecodeSnapshot(raw []byte) (Snapshot, error) {
	if len(raw) == 0 || len(raw) > MaxSnapshotBytes {
		return Snapshot{}, ErrCorrupt
	}
	candidate := Snapshot{raw: string(raw)}
	if _, err := decode(candidate); err != nil {
		return Snapshot{}, err
	}
	return candidate, nil
}
func (s Snapshot) decodedBinding(actor syntax.DID, issuer string) (state, error) {
	if err := binding(actor, issuer); err != nil {
		return state{}, err
	}
	if s.IsAbsent() {
		return state{}, nil
	}
	value, err := decode(s)
	if err != nil {
		return state{}, err
	}
	if value.Actor != actor.String() || value.Issuer != issuer {
		return state{}, ErrCorrupt
	}
	return value, nil
}
func (s Snapshot) ValidateBinding(actor syntax.DID, issuer string) error {
	_, err := s.decodedBinding(actor, issuer)
	return err
}
func ValidateReplacement(actor syntax.DID, issuer string, prior, next Snapshot) error {
	if err := prior.ValidateBinding(actor, issuer); err != nil {
		return err
	}
	if next.IsAbsent() {
		return ErrCorrupt
	}
	if err := next.ValidateBinding(actor, issuer); err != nil {
		return err
	}
	after, _ := decode(next)
	var revision uint64
	if !prior.IsAbsent() {
		before, _ := decode(prior)
		revision = before.Revision
		if after.LastTime < before.LastTime {
			return ErrClock
		}
	}
	if revision == math.MaxUint64 {
		return ErrOverflow
	}
	if after.Revision != revision+1 {
		return ErrConflict
	}
	return nil
}

// In-memory adapter is useful for tests and small hosts but is not durable.
type MemoryStore struct {
	mu     sync.Mutex
	actor  syntax.DID
	issuer string
	value  Snapshot
}

func NewMemoryStore(actor syntax.DID, issuer string) (*MemoryStore, error) {
	if err := binding(actor, issuer); err != nil {
		return nil, err
	}
	return &MemoryStore{actor: actor, issuer: issuer}, nil
}
func (s *MemoryStore) Load(ctx context.Context) (Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.value.ValidateBinding(s.actor, s.issuer); err != nil {
		return Snapshot{}, err
	}
	return s.value, nil
}
func (s *MemoryStore) CompareAndSwap(ctx context.Context, old, next Snapshot) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ValidateReplacement(s.actor, s.issuer, old, next); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.value != old {
		return ErrConflict
	}
	s.value = next
	return nil
}
