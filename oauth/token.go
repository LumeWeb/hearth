package oauth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"math"
	"net/url"
	"strconv"
	"strings"
)

type TokenResponse struct {
	Access, Refresh, Scope, Nonce string
	ExpiresIn                     int64
}

func validVerifier(v string) bool {
	if len(v) < 43 || len(v) > 128 {
		return false
	}
	for _, r := range v {
		asciiAlnum := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
		if !asciiAlnum && !strings.ContainsRune("-._~", r) {
			return false
		}
	}
	return true
}
func refreshCredential(actor, issuer string, f familyRecord) string {
	key, _ := base64.RawURLEncoding.DecodeString(f.Key)
	mac := hmac.New(sha256.New, key)
	_, _ = fmt.Fprintf(mac, "r1\x00%s\x00%s\x00%s\x00%s\x00%s\x00%d", actor, issuer, f.Client, f.JKT, f.ID, f.Generation)
	return "r1." + f.ID + "." + strconv.FormatUint(f.Generation, 10) + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
func refreshFamily(raw string) (string, uint64, bool) {
	parts := strings.Split(raw, ".")
	if len(raw) > 128 || len(parts) != 4 || parts[0] != "r1" || !validDigest(parts[1]) || !validDigest(parts[3]) || len(parts[2]) == 0 || len(parts[2]) > 20 {
		return "", 0, false
	}
	generation, err := strconv.ParseUint(parts[2], 10, 64)
	return parts[1], generation, err == nil && strconv.FormatUint(generation, 10) == parts[2]
}
func authenticRefresh(actor, issuer, raw string, f familyRecord) bool {
	if !f.Refresh {
		return false
	}
	_, gen, ok := refreshFamily(raw)
	if !ok {
		return false
	}
	f.Generation = gen
	return hmac.Equal([]byte(raw), []byte(refreshCredential(actor, issuer, f)))
}
func bindingMatches(b requestBinding, c authenticatedClient, p checkedProof) bool {
	return b.Client == c.Metadata.ID && b.Application == c.Metadata.Application && (!b.Refresh || c.Metadata.Refresh) && b.Method == c.Metadata.Method && b.KeyID == c.Key.ID && b.KeyJKT == c.Key.JKT && b.JKT == p.JKT
}
func familyMatches(f familyRecord, c authenticatedClient, p checkedProof) bool {
	return f.Client == c.Metadata.ID && f.Method == c.Metadata.Method && f.KeyID == c.Key.ID && f.KeyJKT == c.Key.JKT && f.JKT == p.JKT
}
func (s *Server) redeem(ctx context.Context, form url.Values, c authenticatedClient, p checkedProof) (TokenResponse, error) {
	var result TokenResponse
	if s == nil || s.proof == nil {
		return result, ErrCorrupt
	}
	if form.Get("resource") != "" && form.Get("resource") != s.proof.config.Issuer {
		return result, invalidRequest
	}
	random, err := randomDigest()
	if err != nil {
		return result, err
	}
	access := "a1." + random
	id, err := randomDigest()
	if err != nil {
		return result, err
	}
	key, err := randomDigest()
	if err != nil {
		return result, err
	}
	var issued familyRecord
	var rejection error
	var nowCommitted int64
	err = s.proof.transitionProof(ctx, AuthorizationServer, p, func(v *state, now int64) error {
		rejection = nil
		nowCommitted = now
		issued = familyRecord{}
		if v.Service == nil {
			v.Service = &serviceState{Version: 1}
		}
		st := v.Service
		pruneService(st, now)
		switch form.Get("grant_type") {
		case "authorization_code":
			codeHash := digest([]byte(form.Get("code")))
			for i := range st.Families {
				f := &st.Families[i]
				if f.Receipt.CodeHash != codeHash {
					continue
				}
				if !familyMatches(*f, c, p) || form.Get("redirect_uri") != f.Receipt.Redirect || !validVerifier(form.Get("code_verifier")) || digest([]byte(form.Get("code_verifier"))) != f.Receipt.Challenge {
					return invalidGrant
				}
				f.Revoked = true
				rejection = invalidGrant
				return nil
			}
			for i, code := range st.Codes {
				if code.Hash != codeHash {
					continue
				}
				if code.Until <= now || !bindingMatches(code.Binding, c, p) || form.Get("redirect_uri") != code.Binding.Redirect || !validVerifier(form.Get("code_verifier")) || digest([]byte(form.Get("code_verifier"))) != code.Binding.Challenge {
					return invalidGrant
				}
				if len(st.Families) >= maxFamilies {
					return ErrCapacity
				}
				ttl := int64(14 * 86400)
				if c.Metadata.Method == "private_key_jwt" {
					ttl = 30 * 86400
				}
				if !code.Binding.Refresh {
					ttl = 300
				}
				issued = familyRecord{ID: id, Client: code.Binding.Client, Scope: code.Binding.Scope, JKT: code.Binding.JKT, KeyID: code.Binding.KeyID, KeyJKT: code.Binding.KeyJKT, Method: code.Binding.Method, Key: key, Refresh: code.Binding.Refresh, AccessHash: digest([]byte(access)), Until: now + ttl, AccessUntil: now + 300, Receipt: redemptionReceipt{CodeHash: code.Hash, Redirect: code.Binding.Redirect, Challenge: code.Binding.Challenge, Application: code.Binding.Application}}
				if issued.Refresh {
					issued.RefreshHash = digest([]byte(refreshCredential(s.proof.config.Actor.String(), s.proof.config.Issuer, issued)))
				} else {
					issued.Key = ""
				}
				st.Families = append(st.Families, issued)
				st.Codes = append(st.Codes[:i], st.Codes[i+1:]...)
				return nil
			}
			return invalidGrant
		case "refresh_token":
			raw := form.Get("refresh_token")
			familyID, generation, ok := refreshFamily(raw)
			if !ok {
				return invalidGrant
			}
			for i := range st.Families {
				f := &st.Families[i]
				if f.ID != familyID {
					continue
				}
				if !f.Refresh || !c.Metadata.Refresh || f.Until <= now || f.Revoked || !familyMatches(*f, c, p) || !authenticRefresh(s.proof.config.Actor.String(), s.proof.config.Issuer, raw, *f) {
					return invalidGrant
				}
				if generation != f.Generation || digest([]byte(raw)) != f.RefreshHash {
					f.Revoked = true
					rejection = invalidGrant
					return nil
				}
				scope := f.Scope
				if form.Get("scope") != "" {
					var err error
					scope, err = requestedScope(form.Get("scope"), f.Scope)
					if err != nil {
						return err
					}
				}
				if _, err := requestedScope(scope, c.Metadata.Scope); err != nil {
					return err
				}
				if f.Generation == math.MaxUint64 {
					return ErrOverflow
				}
				f.Generation++
				f.Scope = scope
				f.AccessHash = digest([]byte(access))
				f.AccessUntil = min(now+300, f.Until)
				f.RefreshHash = digest([]byte(refreshCredential(s.proof.config.Actor.String(), s.proof.config.Issuer, *f)))
				issued = *f
				return nil
			}
			return invalidGrant
		default:
			return protocolError("unsupported_grant_type")
		}
	})
	if err != nil {
		return result, err
	}
	nonce, err := s.CurrentNonce(ctx, AuthorizationServer)
	if err != nil {
		return result, err
	}
	result.Nonce = nonce
	if rejection != nil {
		return result, rejection
	}
	result.Access = access
	result.Scope = issued.Scope
	result.ExpiresIn = max(issued.AccessUntil-nowCommitted, 0)
	if issued.Refresh {
		result.Refresh = refreshCredential(s.proof.config.Actor.String(), s.proof.config.Issuer, issued)
	}
	return result, nil
}
func accessReference(hash string) string {
	return "oauth1." + digest([]byte("access-reference\x00"+hash))
}
func (s *Server) ResolveGrant(ctx context.Context, reference string) (Grant, error) {
	if len(reference) != 50 || !strings.HasPrefix(reference, "oauth1.") {
		return Grant{}, ErrInvalidToken
	}
	v, err := s.readState(ctx)
	if err != nil {
		return Grant{}, err
	}
	now := s.proof.config.Clock().Unix()
	if v.Service != nil {
		for _, f := range v.Service.Families {
			if !f.Revoked && f.Until > now && f.AccessUntil > now && accessReference(f.AccessHash) == reference {
				return Grant{Reference: reference, Subject: s.proof.config.Actor, ClientID: f.Client, Scope: f.Scope}, nil
			}
		}
	}
	return Grant{}, ErrInvalidToken
}
func (s *Server) VerifyResource(ctx context.Context, jwt, method, target string, token []byte) (Grant, error) {
	if len(token) == 0 || len(token) > 128 {
		return Grant{}, ErrInvalidToken
	}
	hash := digest(token)
	v, err := s.readState(ctx)
	if err != nil {
		return Grant{}, err
	}
	now := s.proof.config.Clock().Unix()
	var jkt string
	if v.Service != nil {
		for _, f := range v.Service.Families {
			if !f.Revoked && f.Until > now && f.AccessUntil > now && f.AccessHash == hash {
				jkt = f.JKT
			}
		}
	}
	if jkt == "" {
		return Grant{}, ErrInvalidToken
	}
	proof, err := s.proof.verify(jwt, method, target, token, jkt, ResourceServer)
	if err != nil {
		return Grant{}, err
	}
	var grant Grant
	err = s.proof.transitionProof(ctx, ResourceServer, proof, func(v *state, now int64) error {
		if v.Service != nil {
			for _, f := range v.Service.Families {
				if f.AccessHash == hash && f.JKT == jkt && !f.Revoked && f.Until > now && f.AccessUntil > now {
					grant = Grant{Reference: accessReference(hash), Subject: s.proof.config.Actor, ClientID: f.Client, Scope: f.Scope}
					return nil
				}
			}
		}
		return ErrInvalidToken
	})
	return grant, err
}
func (s *Server) Revoke(ctx context.Context, raw string, c authenticatedClient, p checkedProof) (string, error) {
	if len(raw) == 0 || len(raw) > 128 {
		return "", invalidRequest
	}
	err := s.proof.transitionProof(ctx, AuthorizationServer, p, func(v *state, now int64) error {
		if v.Service == nil {
			return nil
		}
		for i := range v.Service.Families {
			f := &v.Service.Families[i]
			if !familyMatches(*f, c, p) {
				continue
			}
			id, _, ok := refreshFamily(raw)
			if f.AccessHash == digest([]byte(raw)) || ok && id == f.ID && authenticRefresh(s.proof.config.Actor.String(), s.proof.config.Issuer, raw, *f) {
				f.Revoked = true
			}
		}
		return nil
	})
	if err != nil {
		return "", err
	}
	return s.CurrentNonce(ctx, AuthorizationServer)
}
