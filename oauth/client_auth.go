package oauth

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/json"
	"math/big"
	"net/url"
	"slices"
	"strings"
)

type authenticatedClient struct {
	Metadata clientMetadata
	Key      assertionKey
}

func (s *Server) authenticateClient(ctx context.Context, form url.Values, p checkedProof) (authenticatedClient, error) {
	var out authenticatedClient
	if s == nil || s.proof == nil {
		return out, ErrCorrupt
	}
	old, err := s.proof.config.Store.Load(ctx)
	if err != nil {
		return out, err
	}
	if err = old.ValidateBinding(s.proof.config.Actor, s.proof.config.Issuer); err != nil {
		return out, err
	}
	if old.IsAbsent() {
		return out, ErrNonce
	}
	v, err := decode(old)
	if err != nil {
		return out, err
	}
	now := s.proof.config.Clock().Unix()
	if now < v.LastTime {
		return out, ErrClock
	}
	if !acceptsNonce(v.Nonces[AuthorizationServer], p.nonce, now) {
		return out, ErrNonce
	}
	metadata, err := s.client(ctx, form.Get("client_id"))
	out.Metadata = metadata
	if err != nil {
		return out, err
	}
	if err = s.reconcileKeys(ctx, metadata); err != nil {
		return out, err
	}
	assertion := form.Get("client_assertion")
	if metadata.Method == "none" {
		if assertion != "" || form.Get("client_assertion_type") != "" || form.Get("client_secret") != "" {
			return out, ErrInvalidProof
		}
		return out, nil
	}
	if assertion == "" || len(assertion) > 8192 || form.Get("client_assertion_type") != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" || form.Get("client_secret") != "" {
		return out, ErrInvalidProof
	}
	parts := strings.Split(assertion, ".")
	if len(parts) != 3 {
		return out, ErrInvalidProof
	}
	hb, err := decodePart(parts[0], 2048)
	if err != nil {
		return out, err
	}
	cb, err := decodePart(parts[1], 4096)
	if err != nil {
		return out, err
	}
	signature, err := decodePart(parts[2], 64)
	if err != nil || len(signature) != 64 {
		return out, ErrInvalidProof
	}
	header, err := parseJSONObject(hb)
	if err != nil || len(header) != 2 {
		return out, ErrInvalidProof
	}
	alg, err := stringField(header, "alg")
	if err != nil || alg != "ES256" {
		return out, ErrInvalidProof
	}
	kid, err := stringField(header, "kid")
	if err != nil {
		return out, err
	}
	for _, k := range metadata.Keys {
		if k.ID == kid {
			out.Key = k
			break
		}
	}
	if out.Key.Public == nil || out.Key.JKT == p.JKT {
		return out, ErrInvalidProof
	}
	digestJWT := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if !ecdsa.Verify(out.Key.Public, digestJWT[:], new(big.Int).SetBytes(signature[:32]), new(big.Int).SetBytes(signature[32:])) {
		return out, ErrInvalidProof
	}
	claims, err := parseJSONObject(cb)
	if err != nil {
		return out, err
	}
	for _, name := range []string{"iss", "sub"} {
		value, e := stringField(claims, name)
		if e != nil || value != metadata.ID {
			return out, ErrInvalidProof
		}
	}
	var audiences []string
	if raw := claims["aud"]; len(raw) > 0 && raw[0] == '"' {
		var single string
		if json.Unmarshal(raw, &single) != nil {
			return out, ErrInvalidProof
		}
		audiences = []string{single}
	} else if json.Unmarshal(raw, &audiences) != nil {
		return out, ErrInvalidProof
	}
	if !slices.Contains(audiences, s.proof.config.Issuer) {
		return out, ErrInvalidProof
	}
	jti, err := stringField(claims, "jti")
	if err != nil || len(jti) > 128 {
		return out, ErrInvalidProof
	}
	iat, err := integerField(claims, "iat")
	if err != nil {
		return out, err
	}
	exp, err := integerField(claims, "exp")
	if err != nil || exp <= iat || iat < now-120 || iat > now+30 || exp <= now || exp > now+300 {
		return out, ErrInvalidProof
	}
	if _, present := claims["nbf"]; present {
		nbf, e := integerField(claims, "nbf")
		if e != nil || nbf > now+30 {
			return out, ErrInvalidProof
		}
	}
	err = s.proof.change(ctx, func(v *state, now int64) error {
		if !acceptsNonce(v.Nonces[AuthorizationServer], p.nonce, now) {
			return ErrNonce
		}
		if exp <= now || exp > now+300 {
			return ErrInvalidProof
		}
		if v.Service == nil {
			v.Service = &serviceState{Version: 1}
		}
		pruneService(v.Service, now)
		hash := digest([]byte("assertion\x00" + metadata.ID + "\x00" + jti))
		for _, used := range v.Service.Assertions {
			if used.Hash == hash && used.Until > now {
				return ErrReplay
			}
		}
		if len(v.Service.Assertions) >= maxAssertions {
			return ErrCapacity
		}
		v.Service.Assertions = append(v.Service.Assertions, replayRecord{Hash: hash, Until: exp})
		return nil
	})
	return out, err
}

// Re-fetching proves key removal; a failed document fetch cannot revoke grants.
func (s *Server) reconcileKeys(ctx context.Context, c clientMetadata) error {
	old, err := s.proof.config.Store.Load(ctx)
	if err != nil {
		return err
	}
	if err = old.ValidateBinding(s.proof.config.Actor, s.proof.config.Issuer); err != nil || old.IsAbsent() {
		return err
	}
	v, err := decode(old)
	if err != nil {
		return err
	}
	missing := func(f familyRecord) bool {
		if f.Client != c.ID || f.Revoked || f.Method != "private_key_jwt" {
			return false
		}
		if c.Method != "private_key_jwt" {
			return true
		}
		for _, k := range c.Keys {
			if k.ID == f.KeyID && k.JKT == f.KeyJKT {
				return false
			}
		}
		return true
	}
	needed := false
	if v.Service != nil {
		if slices.ContainsFunc(v.Service.Families, missing) {
			needed = true
		}
	}
	if !needed {
		return nil
	}
	return s.proof.change(ctx, func(v *state, now int64) error {
		if v.Service != nil {
			for i := range v.Service.Families {
				if missing(v.Service.Families[i]) {
					v.Service.Families[i].Revoked = true
				}
			}
		}
		return nil
	})
}
