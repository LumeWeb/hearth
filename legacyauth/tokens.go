package legacyauth

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
)

type CredentialClass uint8

const (
	Owner CredentialClass = iota + 1
	App
)

type Use uint8

const (
	AccessUse Use = iota + 1
	RefreshUse
)

type Need uint8

const (
	NeedAnySession Need = iota + 1
	NeedOwnerSession
	NeedPrivilegedSession
)

type Reference string
type Access struct {
	Reference  Reference
	Class      CredentialClass
	Privileged bool
}
type TokenPair struct {
	AccessJWT  string `json:"accessJwt"`
	RefreshJWT string `json:"refreshJwt"`
}

func (TokenPair) String() string   { return "legacyauth.TokenPair[redacted]" }
func (TokenPair) GoString() string { return "legacyauth.TokenPair[redacted]" }

const (
	ownerScope         = "com.atproto.access"
	appScope           = "com.atproto.appPass"
	appPrivilegedScope = "com.atproto.appPassPrivileged"
	refreshScope       = "com.atproto.refresh"
)

type claims struct {
	jwt.RegisteredClaims
	Scope   string `json:"scope"`
	Session string `json:"sid"`
}

func (c *claims) UnmarshalJSON(raw []byte) error {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return ErrAuthentication
	}
	for _, name := range []string{"iat", "exp"} {
		if _, err := strconv.ParseInt(string(fields[name]), 10, 64); err != nil {
			return ErrAuthentication
		}
	}
	type plain claims
	return json.Unmarshal(raw, (*plain)(c))
}
func access(s sessionRecord) Access {
	class := App
	if s.Class == classOwner {
		class = Owner
	}
	return Access{Reference: Reference("legacy1." + s.SID + "." + s.AccessJTI), Class: class, Privileged: s.Class == classAppPrivileged}
}
func (a *Authority) issue(value state, class, appID string, now int64) (sessionRecord, TokenPair, error) {
	if class != classOwner && !validAppClass(class) || class == classOwner && appID != "" || class != classOwner && appID == "" {
		return sessionRecord{}, TokenPair{}, ErrCorrupt
	}
	excluded := make([]string, 0, 3*len(value.Sessions)+3)
	for _, s := range value.Sessions {
		excluded = append(excluded, s.SID, s.AccessJTI, s.RefreshJTI)
	}
	ids := [3]string{}
	for i := range ids {
		next, err := a.random(16, excluded...)
		if err != nil {
			return sessionRecord{}, TokenPair{}, err
		}
		ids[i] = next
		excluded = append(excluded, next)
	}
	s := sessionRecord{SID: ids[0], AccessJTI: ids[1], RefreshJTI: ids[2], IssuedAt: now, AccessUntil: now + 7200, RefreshUntil: now + 86400, Class: class, AppID: appID}
	key, _ := base64.RawURLEncoding.DecodeString(value.JWTKey)
	sign := func(scope, id string, until int64) (string, error) {
		claims := claims{RegisteredClaims: jwt.RegisteredClaims{Issuer: a.binding.Service.String(), Subject: a.binding.Actor.String(), Audience: jwt.ClaimStrings{a.binding.Service.String()}, IssuedAt: jwt.NewNumericDate(time.Unix(now, 0)), ExpiresAt: jwt.NewNumericDate(time.Unix(until, 0)), ID: id}, Scope: scope, Session: s.SID}
		return jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString(key)
	}
	scope := appScope
	switch class {
	case classOwner:
		scope = ownerScope
	case classAppPrivileged:
		scope = appPrivilegedScope
	}
	accessJWT, err := sign(scope, s.AccessJTI, s.AccessUntil)
	if err != nil {
		return sessionRecord{}, TokenPair{}, ErrCorrupt
	}
	refreshJWT, err := sign(refreshScope, s.RefreshJTI, s.RefreshUntil)
	if err != nil {
		return sessionRecord{}, TokenPair{}, ErrCorrupt
	}
	return s, TokenPair{AccessJWT: accessJWT, RefreshJWT: refreshJWT}, nil
}
func (a *Authority) verifyToken(value state, now int64, raw string, use Use) (sessionRecord, error) {
	if use != AccessUse && use != RefreshUse || len(raw) == 0 || len(raw) > 4096 {
		return sessionRecord{}, ErrAuthentication
	}
	var c claims
	key, _ := base64.RawURLEncoding.DecodeString(value.JWTKey)
	_, err := jwt.ParseWithClaims(raw, &c, func(*jwt.Token) (any, error) { return key, nil }, jwt.WithValidMethods([]string{"HS256"}), jwt.WithExpirationRequired(), jwt.WithIssuedAt(), jwt.WithIssuer(a.binding.Service.String()), jwt.WithSubject(a.binding.Actor.String()), jwt.WithAudience(a.binding.Service.String()), jwt.WithTimeFunc(func() time.Time { return time.Unix(now, 0) }))
	if err != nil || c.IssuedAt == nil || c.ExpiresAt == nil || len(c.Audience) != 1 || c.Audience[0] != a.binding.Service.String() || !fixed(c.Session, 16, true) || !fixed(c.ID, 16, true) {
		return sessionRecord{}, ErrAuthentication
	}
	for _, s := range value.Sessions {
		if s.SID != c.Session {
			continue
		}
		scope, jti, until := refreshScope, s.RefreshJTI, s.RefreshUntil
		if use == AccessUse {
			scope, jti, until = appScope, s.AccessJTI, s.AccessUntil
			switch s.Class {
			case classOwner:
				scope = ownerScope
			case classAppPrivileged:
				scope = appPrivilegedScope
			}
		}
		if now < until && now < s.RefreshUntil && c.Scope == scope && c.ID == jti && c.IssuedAt.Unix() == s.IssuedAt && c.ExpiresAt.Unix() == until {
			return s, nil
		}
	}
	return sessionRecord{}, ErrAuthentication
}
func liveReference(value state, now int64, ref Reference, need Need) (sessionRecord, error) {
	if need != NeedAnySession && need != NeedOwnerSession && need != NeedPrivilegedSession {
		return sessionRecord{}, ErrDenied
	}
	parts := strings.Split(string(ref), ".")
	if len(parts) != 3 || parts[0] != "legacy1" || !fixed(parts[1], 16, true) || !fixed(parts[2], 16, true) {
		return sessionRecord{}, ErrDenied
	}
	for _, s := range value.Sessions {
		if s.SID == parts[1] && s.AccessJTI == parts[2] && now < s.AccessUntil && now < s.RefreshUntil && sessionMeetsNeed(s, need) {
			return s, nil
		}
	}
	return sessionRecord{}, ErrDenied
}
func sessionMeetsNeed(s sessionRecord, need Need) bool {
	switch need {
	case NeedAnySession:
		return true
	case NeedOwnerSession:
		return s.Class == classOwner
	case NeedPrivilegedSession:
		return s.Class == classOwner || s.Class == classAppPrivileged
	default:
		return false
	}
}
func (a *Authority) Verify(ctx context.Context, raw string, use Use) (Access, error) {
	if err := a.ready(); err != nil {
		return Access{}, err
	}
	_, value, now, err := a.load(ctx, false)
	if err != nil {
		return Access{}, err
	}
	s, err := a.verifyToken(value, now, raw, use)
	if err != nil {
		return Access{}, err
	}
	return access(s), nil
}
func (a *Authority) AuthorizeReference(ctx context.Context, ref Reference, need Need) error {
	if err := a.ready(); err != nil {
		return err
	}
	_, value, now, err := a.load(ctx, false)
	if err != nil {
		return err
	}
	_, err = liveReference(value, now, ref, need)
	return err
}
func (a *Authority) Refresh(ctx context.Context, raw string) (TokenPair, error) {
	if err := a.ready(); err != nil {
		return TokenPair{}, err
	}
	for range retries {
		old, value, now, err := a.load(ctx, false)
		if err != nil {
			return TokenPair{}, err
		}
		previous, err := a.verifyToken(value, now, raw, RefreshUse)
		if err != nil {
			return TokenPair{}, err
		}
		next, pair, err := a.issue(value, previous.Class, previous.AppID, now)
		if err != nil {
			return TokenPair{}, err
		}
		retained := make([]sessionRecord, 0, len(value.Sessions))
		for _, s := range value.Sessions {
			if s.SID != previous.SID && now < s.RefreshUntil {
				retained = append(retained, s)
			}
		}
		value.Sessions = append(retained, next)
		value.LastTime = now
		if _, err = a.save(ctx, old, value); err == nil {
			return pair, nil
		} else if !errors.Is(err, ErrConflict) {
			return TokenPair{}, err
		}
	}
	return TokenPair{}, ErrConflict
}
func (a *Authority) RevokeSession(ctx context.Context, raw string) error {
	if err := a.ready(); err != nil {
		return err
	}
	for range retries {
		old, value, now, err := a.load(ctx, false)
		if err != nil {
			return err
		}
		previous, err := a.verifyToken(value, now, raw, RefreshUse)
		if err != nil {
			return err
		}
		retained := make([]sessionRecord, 0, len(value.Sessions))
		for _, s := range value.Sessions {
			if s.SID != previous.SID && now < s.RefreshUntil {
				retained = append(retained, s)
			}
		}
		value.Sessions = retained
		value.LastTime = now
		if _, err = a.save(ctx, old, value); err == nil {
			return nil
		} else if !errors.Is(err, ErrConflict) {
			return err
		}
	}
	return ErrConflict
}
