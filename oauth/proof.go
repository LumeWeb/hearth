package oauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"math/big"
	"net/url"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
)

var (
	ErrInvalidProof = errors.New("oauth: invalid DPoP proof")
	ErrNonce        = errors.New("oauth: DPoP nonce required")
	ErrReplay       = errors.New("oauth: replayed proof")
)

type Role int

const (
	AuthorizationServer Role = iota
	ResourceServer
)

type Config struct {
	Actor          syntax.DID
	Issuer         string
	Store          StateStore
	Clock          func() time.Time
	ReplayCapacity int
}
type ProofAuthority struct{ config Config }

// Proof attests possession, not a client, token, account, or grant.
type Proof struct{ JKT string }

// ProofKey keeps the public name used by callers of the earlier proof API.
type ProofKey = Proof

func New(config Config) (*ProofAuthority, error) {
	if config.Store == nil || binding(config.Actor, config.Issuer) != nil {
		return nil, ErrCorrupt
	}
	if config.Clock == nil {
		config.Clock = time.Now
	}
	if config.ReplayCapacity == 0 {
		config.ReplayCapacity = maxReplay
	}
	if config.ReplayCapacity < 1 || config.ReplayCapacity > maxReplay {
		return nil, ErrCapacity
	}
	return &ProofAuthority{config: config}, nil
}
func randomDigest() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}
func newState(actor syntax.DID, issuer string, now int64) (state, error) {
	epoch, err := randomDigest()
	if err != nil {
		return state{}, err
	}
	return state{Version: 1, Actor: actor.String(), Issuer: issuer, Epoch: epoch, LastTime: now}, nil
}
func (a *ProofAuthority) change(ctx context.Context, mutate func(*state, int64) error) error {
	if a == nil {
		return ErrCorrupt
	}
	for range 16 {
		if err := ctx.Err(); err != nil {
			return err
		}
		old, err := a.config.Store.Load(ctx)
		if err != nil {
			return err
		}
		current, err := old.decodedBinding(a.config.Actor, a.config.Issuer)
		if err != nil {
			return err
		}
		now := a.config.Clock().Unix()
		if now <= 0 || now > math.MaxInt64-600 {
			return ErrClock
		}
		if old.IsAbsent() {
			current, err = newState(a.config.Actor, a.config.Issuer, now)
			if err != nil {
				return err
			}
		}
		if now < current.LastTime {
			return ErrClock
		}
		if current.Revision == ^uint64(0) {
			return ErrOverflow
		}
		current.LastTime = now
		if err = mutate(&current, now); err != nil {
			return err
		}
		current.Revision++
		next, err := encode(current)
		if err != nil {
			return err
		}
		err = a.config.Store.CompareAndSwap(ctx, old, next)
		if errors.Is(err, ErrConflict) {
			continue
		}
		return err
	}
	return ErrConflict
}

// Reset revokes every OAuth grant and session while preserving the actor and
// issuer binding. It cannot erase independent legacy credentials.
func (a *ProofAuthority) Reset(ctx context.Context) error {
	return a.change(ctx, func(v *state, now int64) error {
		epoch, err := randomDigest()
		if err != nil {
			return err
		}
		v.Epoch = epoch
		v.Nonces = [2]noncePair{}
		v.Replay = nil
		v.Service = nil
		return nil
	})
}
func (a *ProofAuthority) Nonce(ctx context.Context, role Role) (string, error) {
	if a == nil || role != AuthorizationServer && role != ResourceServer {
		return "", ErrInvalidProof
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	old, err := a.config.Store.Load(ctx)
	if err != nil {
		return "", err
	}
	if err = old.ValidateBinding(a.config.Actor, a.config.Issuer); err != nil {
		return "", err
	}
	now := a.config.Clock().Unix()
	if now <= 0 || now > math.MaxInt64-600 {
		return "", ErrClock
	}
	if !old.IsAbsent() {
		v, err := decode(old)
		if err != nil {
			return "", err
		}
		if now < v.LastTime {
			return "", ErrClock
		}
		pair := v.Nonces[role]
		if pair.Current.Value != "" && now-pair.Current.Issued < 120 {
			return pair.Current.Value, nil
		}
	}
	var result string
	err = a.change(ctx, func(v *state, now int64) error {
		pair := &v.Nonces[role]
		if pair.Current.Value != "" && now-pair.Current.Issued < 120 {
			result = pair.Current.Value
			return nil
		}
		value, err := randomDigest()
		if err != nil {
			return err
		}
		if pair.Current.Value != "" {
			pair.Previous = nonceRecord{Value: pair.Current.Value, Issued: now}
		}
		pair.Current = nonceRecord{Value: value, Issued: now}
		result = value
		return nil
	})
	return result, err
}
func parseJSONObject(raw []byte) (map[string]json.RawMessage, error) {
	if len(raw) == 0 || len(raw) > 8192 {
		return nil, ErrInvalidProof
	}
	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	token, err := decoder.Token()
	if err != nil || token != json.Delim('{') {
		return nil, ErrInvalidProof
	}
	fields := map[string]json.RawMessage{}
	for decoder.More() {
		keyToken, err := decoder.Token()
		if err != nil {
			return nil, ErrInvalidProof
		}
		key, ok := keyToken.(string)
		if !ok || fields[key] != nil {
			return nil, ErrInvalidProof
		}
		var value json.RawMessage
		if err = decoder.Decode(&value); err != nil {
			return nil, ErrInvalidProof
		}
		fields[key] = value
	}
	token, err = decoder.Token()
	if err != nil || token != json.Delim('}') {
		return nil, ErrInvalidProof
	}
	if err = decoder.Decode(&token); err != io.EOF {
		return nil, ErrInvalidProof
	}
	return fields, nil
}
func stringField(fields map[string]json.RawMessage, name string) (string, error) {
	var v string
	raw, ok := fields[name]
	if !ok || json.Unmarshal(raw, &v) != nil || v == "" {
		return "", ErrInvalidProof
	}
	return v, nil
}
func integerField(fields map[string]json.RawMessage, name string) (int64, error) {
	raw, ok := fields[name]
	if !ok || len(raw) == 0 || raw[0] == '"' || strings.ContainsAny(string(raw), ".eE") {
		return 0, ErrInvalidProof
	}
	var value int64
	if json.Unmarshal(raw, &value) != nil {
		return 0, ErrInvalidProof
	}
	return value, nil
}
func decodePart(encoded string, limit int) ([]byte, error) {
	if len(encoded) > limit*2 {
		return nil, ErrInvalidProof
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(encoded)
	if err != nil || len(raw) > limit || base64.RawURLEncoding.EncodeToString(raw) != encoded {
		return nil, ErrInvalidProof
	}
	return raw, nil
}
func parseKey(raw json.RawMessage) (*ecdsa.PublicKey, string, error) {
	fields, err := parseJSONObject(raw)
	if err != nil || len(fields) != 4 {
		return nil, "", ErrInvalidProof
	}
	for name, expected := range map[string]string{"kty": "EC", "crv": "P-256"} {
		value, e := stringField(fields, name)
		if e != nil || value != expected {
			return nil, "", ErrInvalidProof
		}
	}
	x64, err := stringField(fields, "x")
	if err != nil {
		return nil, "", err
	}
	y64, err := stringField(fields, "y")
	if err != nil {
		return nil, "", err
	}
	xBytes, err := decodePart(x64, 32)
	if err != nil || len(xBytes) != 32 {
		return nil, "", ErrInvalidProof
	}
	yBytes, err := decodePart(y64, 32)
	if err != nil || len(yBytes) != 32 {
		return nil, "", ErrInvalidProof
	}
	point := make([]byte, 65)
	point[0] = 4
	copy(point[1:33], xBytes)
	copy(point[33:], yBytes)
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), point)
	if err != nil {
		return nil, "", ErrInvalidProof
	}
	return key, digest(fmt.Appendf(nil, `{"crv":"P-256","kty":"EC","x":"%s","y":"%s"}`, x64, y64)), nil
}
func validTarget(raw string) bool {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.User != nil || parsed.Opaque != "" || parsed.Fragment != "" || strings.Contains(raw, "#") || strings.Contains(raw, "\\") || parsed.Path == "" {
		return false
	}
	origin, err := canonicalOrigin("https://" + parsed.Host)
	return err == nil && strings.HasPrefix(raw, origin+"/") && parsed.Scheme == "https" && parsed.Host == strings.TrimPrefix(origin, "https://")
}

type checkedProof struct {
	JKT, jti, nonce string
	iat             int64
}

func (a *ProofAuthority) verify(jwt string, method, target string, token []byte, expectedJKT string, role Role) (checkedProof, error) {
	var result checkedProof
	if len(jwt) > 8192 || len(jwt) < 40 || !validTarget(target) || method == "" {
		return result, ErrInvalidProof
	}
	parts := strings.Split(jwt, ".")
	if len(parts) != 3 {
		return result, ErrInvalidProof
	}
	headerBytes, err := decodePart(parts[0], 2048)
	if err != nil {
		return result, err
	}
	claimsBytes, err := decodePart(parts[1], 4096)
	if err != nil {
		return result, err
	}
	signature, err := decodePart(parts[2], 64)
	if err != nil || len(signature) != 64 {
		return result, ErrInvalidProof
	}
	header, err := parseJSONObject(headerBytes)
	if err != nil || len(header) != 3 {
		return result, ErrInvalidProof
	}
	typ, err := stringField(header, "typ")
	if err != nil || typ != "dpop+jwt" {
		return result, ErrInvalidProof
	}
	alg, err := stringField(header, "alg")
	if err != nil || alg != "ES256" {
		return result, ErrInvalidProof
	}
	key, jkt, err := parseKey(header["jwk"])
	if err != nil || (expectedJKT != "" && jkt != expectedJKT) || !validDigest(jkt) {
		return result, ErrInvalidProof
	}
	digestJWT := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(key, digestJWT[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
		return result, ErrInvalidProof
	}
	claims, err := parseJSONObject(claimsBytes)
	if err != nil {
		return result, err
	}
	nonce, err := stringField(claims, "nonce")
	if err != nil || !validDigest(nonce) {
		return result, ErrNonce
	}
	for _, name := range []string{"htm", "htu", "jti"} {
		if _, err = stringField(claims, name); err != nil {
			return result, err
		}
	}
	htm, _ := stringField(claims, "htm")
	htu, _ := stringField(claims, "htu")
	jti, _ := stringField(claims, "jti")
	iat, err := integerField(claims, "iat")
	if err != nil || htm != method || htu != target || len(jti) > 128 {
		return result, ErrInvalidProof
	}
	if role == AuthorizationServer {
		if _, present := claims["ath"]; present {
			return result, ErrInvalidProof
		}
	} else {
		if len(token) == 0 {
			return result, ErrInvalidProof
		}
		ath, e := stringField(claims, "ath")
		if e != nil || ath != digest(token) {
			return result, ErrInvalidProof
		}
	}
	result = checkedProof{JKT: jkt, jti: jti, nonce: nonce, iat: iat}
	return result, nil
}
func acceptsNonce(pair noncePair, value string, now int64) bool {
	return value != "" && (value == pair.Current.Value && pair.Current.Issued <= now && now-pair.Current.Issued < 180 || value == pair.Previous.Value && pair.Previous.Issued <= now && now-pair.Previous.Issued < 30)
}
func (a *ProofAuthority) consumeWithin(v *state, role Role, p checkedProof, now int64) error {
	if !acceptsNonce(v.Nonces[role], p.nonce, now) {
		return ErrNonce
	}
	if p.iat < now-120 || p.iat > now+30 {
		return ErrInvalidProof
	}
	valid := v.Replay[:0:0]
	for _, entry := range v.Replay {
		if entry.Until >= now {
			valid = append(valid, entry)
		}
	}
	v.Replay = valid
	hash := digest(fmt.Appendf(nil, "%d\x00%s\x00%s", role, p.JKT, p.jti))
	for _, entry := range v.Replay {
		if entry.Hash == hash {
			return ErrReplay
		}
	}
	if len(v.Replay) >= a.config.ReplayCapacity {
		return ErrCapacity
	}
	v.Replay = append(v.Replay, replayRecord{Hash: hash, Until: now + 150})
	return nil
}
func (a *ProofAuthority) consume(ctx context.Context, role Role, p checkedProof) error {
	return a.change(ctx, func(v *state, now int64) error { return a.consumeWithin(v, role, p, now) })
}

func (a *ProofAuthority) CheckASProof(ctx context.Context, jwt, method, target, expectedJKT string) (Proof, error) {
	p, err := a.verify(jwt, method, target, nil, expectedJKT, AuthorizationServer)
	if err != nil {
		return Proof{}, err
	}
	if err = a.consume(ctx, AuthorizationServer, p); err != nil {
		return Proof{}, err
	}
	return Proof{JKT: p.JKT}, nil
}
func (a *ProofAuthority) CheckResourceProof(ctx context.Context, jwt, method, target string, token []byte, expectedJKT string) (Proof, error) {
	p, err := a.verify(jwt, method, target, token, expectedJKT, ResourceServer)
	if err != nil {
		return Proof{}, err
	}
	if err = a.consume(ctx, ResourceServer, p); err != nil {
		return Proof{}, err
	}
	return Proof{JKT: p.JKT}, nil
}
