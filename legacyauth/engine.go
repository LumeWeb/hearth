package legacyauth

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"reflect"
	"slices"
	"sync/atomic"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"golang.org/x/crypto/bcrypt"
)

var (
	ErrAuthentication = errors.New("legacyauth: authentication failed")
	ErrDenied         = errors.New("legacyauth: denied")
	ErrInvalid        = errors.New("legacyauth: invalid request or lifecycle")
	ErrRateLimited    = errors.New("legacyauth: rate limited")
	ErrUnsupported    = errors.New("legacyauth: unsupported")
	ErrUnavailable    = errors.New("legacyauth: entropy unavailable")
)

const retries = 4

type Config struct {
	Binding Binding
	Store   StateStore
	Handle  string
	Clock   func() time.Time
	Entropy io.Reader
}

// Authority holds no credential cache. Every grant and mutation reloads the
// caller-owned, separate credential state. Startup is explicit and one-shot.
type Authority struct {
	binding Binding
	store   StateStore
	handle  string
	now     func() time.Time
	entropy io.Reader
	phase   atomic.Uint32
}

func (*Authority) String() string   { return "legacyauth.Authority[redacted]" }
func (*Authority) GoString() string { return "legacyauth.Authority[redacted]" }
func (a *Authority) Actor() (syntax.DID, string) {
	if a == nil {
		return "", ""
	}
	return a.binding.Actor, a.handle
}
func isNil(v any) bool {
	if v == nil {
		return true
	}
	value := reflect.ValueOf(v)
	switch value.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return value.IsNil()
	}
	return false
}
func New(c Config) (*Authority, error) {
	if !validBinding(c.Binding) || isNil(c.Store) {
		return nil, ErrInvalid
	}
	h, err := syntax.ParseHandle(c.Handle)
	if err != nil || h.String() != c.Handle {
		return nil, ErrInvalid
	}
	if c.Clock == nil {
		c.Clock = time.Now
	}
	if c.Entropy == nil {
		c.Entropy = rand.Reader
	} else if isNil(c.Entropy) {
		return nil, ErrInvalid
	}
	return &Authority{binding: c.Binding, store: c.Store, handle: c.Handle, now: c.Clock, entropy: c.Entropy}, nil
}
func (a *Authority) ready() error {
	if a == nil || a.phase.Load() != 2 {
		return ErrInvalid
	}
	return nil
}
func (a *Authority) load(ctx context.Context, allowAbsent bool) (Snapshot, state, int64, error) {
	var empty state
	if err := ctx.Err(); err != nil {
		return Snapshot{}, empty, 0, err
	}
	snap, err := a.store.Load(ctx)
	if err != nil {
		return Snapshot{}, empty, 0, err
	}
	if err = snap.ValidateBinding(a.binding); err != nil {
		return Snapshot{}, empty, 0, err
	}
	now := a.now().Unix()
	if now <= 0 || now > math.MaxInt64-86400 {
		return Snapshot{}, empty, 0, ErrClock
	}
	if snap.IsAbsent() {
		if !allowAbsent {
			return Snapshot{}, empty, 0, ErrCorrupt
		}
		return snap, empty, now, nil
	}
	decoded, err := decode(snap)
	if err != nil {
		return Snapshot{}, empty, 0, err
	}
	if now < decoded.LastTime {
		return Snapshot{}, empty, 0, ErrClock
	}
	return snap, decoded, now, nil
}
func (a *Authority) save(ctx context.Context, old Snapshot, next state) (Snapshot, error) {
	if next.Revision == math.MaxUint64 {
		return Snapshot{}, ErrOverflow
	}
	next.Revision++
	encoded, err := json.Marshal(next)
	if err != nil {
		return Snapshot{}, ErrCorrupt
	}
	candidate, err := DecodeSnapshot(encoded)
	if err != nil {
		return Snapshot{}, err
	}
	if err = ValidateReplacement(a.binding, old, candidate); err != nil {
		return Snapshot{}, err
	}
	if err = a.store.CompareAndSwap(ctx, old, candidate); err != nil {
		return Snapshot{}, err
	}
	return candidate, nil
}
func (a *Authority) random(n int, exclude ...string) (string, error) {
	for range retries {
		raw := make([]byte, n)
		if _, err := io.ReadFull(a.entropy, raw); err != nil {
			return "", ErrUnavailable
		}
		value := base64.RawURLEncoding.EncodeToString(raw)
		if !fixed(value, n, true) {
			continue
		}
		collision := false
		for _, prior := range exclude {
			collision = collision || value == prior
		}
		if !collision {
			return value, nil
		}
	}
	return "", ErrUnavailable
}
func (a *Authority) fresh(previous state, now int64, password string) (state, error) {
	verifier, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return state{}, ErrInvalid
	}
	epoch, err := a.random(16, previous.Epoch)
	if err != nil {
		return state{}, err
	}
	jwtKey, err := a.random(32, previous.JWTKey, previous.AppMACKey)
	if err != nil {
		return state{}, err
	}
	appKey, err := a.random(32, previous.JWTKey, previous.AppMACKey, jwtKey)
	if err != nil {
		return state{}, err
	}
	return state{Version: 1, Binding: a.binding, Revision: previous.Revision, Epoch: epoch, LastTime: now, OwnerVerifier: string(verifier), JWTKey: jwtKey, AppMACKey: appKey, RateWindow: now, Apps: []appRecord{}, Sessions: []sessionRecord{}}, nil
}
func (a *Authority) startup(ctx context.Context, password string, reset bool) (result error) {
	if a == nil || len(password) < 8 || len(password) > 72 || !a.phase.CompareAndSwap(0, 1) {
		return ErrInvalid
	}
	defer func() {
		if result == nil {
			a.phase.Store(2)
		} else {
			a.phase.Store(0)
		}
	}()
	for range retries {
		old, prior, now, err := a.load(ctx, !reset)
		if err != nil {
			return err
		}
		if !reset && !old.IsAbsent() {
			if bcrypt.CompareHashAndPassword([]byte(prior.OwnerVerifier), []byte(password)) != nil {
				return ErrAuthentication
			}
			_, current, _, err := a.load(ctx, false)
			if err != nil {
				return err
			}
			if current.Epoch != prior.Epoch || current.OwnerVerifier != prior.OwnerVerifier {
				return ErrAuthentication
			}
			return nil
		}
		fresh, err := a.fresh(prior, now, password)
		if err != nil {
			return err
		}
		if _, err = a.save(ctx, old, fresh); err == nil {
			return nil
		} else if !errors.Is(err, ErrConflict) {
			return err
		}
	}
	return ErrConflict
}
func (a *Authority) Initialize(ctx context.Context, password string) error {
	return a.startup(ctx, password, false)
}
func (a *Authority) Reset(ctx context.Context, password string) error {
	return a.startup(ctx, password, true)
}
func (a *Authority) reserve(ctx context.Context) (state, error) {
	if err := a.ready(); err != nil {
		return state{}, err
	}
	for range retries {
		old, value, now, err := a.load(ctx, false)
		if err != nil {
			return state{}, err
		}
		if now-value.RateWindow >= 60 {
			value.RateWindow = now
			value.Attempts = 0
		}
		if value.Attempts >= 10 {
			return state{}, ErrRateLimited
		}
		value.Attempts++
		value.LastTime = now
		saved, err := a.save(ctx, old, value)
		if err == nil {
			return decode(saved)
		}
		if !errors.Is(err, ErrConflict) {
			return state{}, err
		}
	}
	return state{}, ErrConflict
}
func (a *Authority) credentials(ctx context.Context, id, password string, ownerOnly bool) (state, string, string, error) {
	if len(id) > 256 || len(password) > 72 {
		return state{}, "", "", ErrAuthentication
	}
	value, err := a.reserve(ctx)
	if err != nil {
		return state{}, "", "", err
	}
	owner := bcrypt.CompareHashAndPassword([]byte(value.OwnerVerifier), []byte(password)) == nil
	class, appID := "", ""
	if owner {
		class = classOwner
	} else if !ownerOnly {
		digest := a.appMAC(value, password)
		for _, p := range value.Apps {
			if equalMAC(digest, p.VerifierMAC) {
				class, appID = classApp, p.ID
			}
		}
	}
	if id != a.handle && id != a.binding.Actor.String() || class == "" {
		return state{}, "", "", ErrAuthentication
	}
	return value, class, appID, nil
}
func sameCredential(value, proof state, class, appID string) bool {
	if value.Epoch != proof.Epoch || value.OwnerVerifier != proof.OwnerVerifier {
		return false
	}
	if class == classOwner {
		return appID == ""
	}
	if class != classApp {
		return false
	}
	for _, prior := range proof.Apps {
		if prior.ID == appID {
			if slices.Contains(value.Apps, prior) {
				return true
			}
		}
	}
	return false
}
func (a *Authority) CheckOwner(ctx context.Context, id, password string) error {
	proof, class, appID, err := a.credentials(ctx, id, password, true)
	if err != nil {
		return err
	}
	_, current, _, err := a.load(ctx, false)
	if err != nil {
		return err
	}
	if !sameCredential(current, proof, class, appID) {
		return ErrAuthentication
	}
	return nil
}
func (a *Authority) login(ctx context.Context, id, password string, ownerOnly bool) (TokenPair, error) {
	proof, class, appID, err := a.credentials(ctx, id, password, ownerOnly)
	if err != nil {
		return TokenPair{}, err
	}
	for range retries {
		old, value, now, err := a.load(ctx, false)
		if err != nil {
			return TokenPair{}, err
		}
		if !sameCredential(value, proof, class, appID) {
			return TokenPair{}, ErrAuthentication
		}
		value.Sessions = prune(value.Sessions, now)
		if len(value.Sessions) >= MaxSessions {
			return TokenPair{}, ErrCapacity
		}
		session, pair, err := a.issue(value, class, appID, now)
		if err != nil {
			return TokenPair{}, err
		}
		value.Sessions = append(value.Sessions, session)
		value.LastTime = now
		if _, err = a.save(ctx, old, value); err == nil {
			return pair, nil
		} else if !errors.Is(err, ErrConflict) {
			return TokenPair{}, err
		}
	}
	return TokenPair{}, ErrConflict
}
func (a *Authority) Login(ctx context.Context, id, password string) (TokenPair, error) {
	return a.login(ctx, id, password, false)
}
func (a *Authority) LoginOwner(ctx context.Context, id, password string) (TokenPair, error) {
	return a.login(ctx, id, password, true)
}
func prune(sessions []sessionRecord, now int64) []sessionRecord {
	kept := make([]sessionRecord, 0, len(sessions))
	for _, s := range sessions {
		if now < s.RefreshUntil {
			kept = append(kept, s)
		}
	}
	return kept
}
