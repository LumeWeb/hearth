package core

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
)

// A service JWT is a bounded signing primitive, not proof of DID publication,
// owner authorization, or replay-resistant account admission by itself.
func SignServiceAuth(ctx context.Context, signer Signer, issuer, audience syntax.DID, method syntax.NSID, ttl time.Duration) (string, error) {
	if ttl < time.Second || ttl > time.Hour {
		return "", ErrInvalid
	}
	now := time.Now().UTC()
	return signServiceAuthAt(ctx, signer, issuer, audience.String(), method, now, now.Add(ttl).Unix())
}
func signServiceAuthUntil(ctx context.Context, signer Signer, issuer syntax.DID, audience string, method syntax.NSID, expiry int64) (string, error) {
	return signServiceAuthAt(ctx, signer, issuer, audience, method, time.Now().UTC(), expiry)
}
func ValidServiceAudience(audience string) bool {
	if len(audience) > 2048 {
		return false
	}
	parts := strings.Split(audience, "#")
	if len(parts) > 2 {
		return false
	}
	if _, err := syntax.ParseDID(parts[0]); err != nil {
		return false
	}
	if len(parts) == 2 {
		if parts[1] == "" {
			return false
		}
		for _, r := range parts[1] {
			asciiAlnum := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
			if !asciiAlnum && !strings.ContainsRune("-._~", r) {
				return false
			}
		}
	}
	return true
}
func signServiceAuthAt(ctx context.Context, signer Signer, issuer syntax.DID, audience string, method syntax.NSID, now time.Time, expiry int64) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if signer == nil || expiry <= now.Unix() || expiry > now.Unix()+3600 || issuer.Method() != "plc" && issuer.Method() != "web" || !ValidServiceAudience(audience) {
		return "", ErrInvalid
	}
	if _, err := syntax.ParseDID(issuer.String()); err != nil {
		return "", ErrInvalid
	}
	if _, err := syntax.ParseNSID(method.String()); err != nil {
		return "", ErrInvalid
	}
	key, err := signer.PublicKey(ctx)
	if err != nil {
		return "", err
	}
	alg := ""
	switch key.(type) {
	case *atcrypto.PublicKeyK256:
		alg = "ES256K"
	case *atcrypto.PublicKeyP256:
		alg = "ES256"
	default:
		return "", ErrInvalid
	}
	var nonce [16]byte
	if _, err = rand.Read(nonce[:]); err != nil {
		return "", err
	}
	header, err := json.Marshal(struct {
		Alg string `json:"alg"`
		Typ string `json:"typ"`
	}{alg, "JWT"})
	if err != nil {
		return "", err
	}
	claims, err := json.Marshal(struct {
		Issuer   string `json:"iss"`
		Audience string `json:"aud"`
		Issued   int64  `json:"iat"`
		Expiry   int64  `json:"exp"`
		ID       string `json:"jti"`
		Method   string `json:"lxm"`
	}{issuer.String(), audience, now.Unix(), expiry, hex.EncodeToString(nonce[:]), method.String()})
	if err != nil {
		return "", err
	}
	signed := base64.RawURLEncoding.EncodeToString(header) + "." + base64.RawURLEncoding.EncodeToString(claims)
	signature, err := signer.Sign(ctx, []byte(signed))
	if err != nil {
		return "", err
	}
	if len(signature) != 64 || key.HashAndVerify([]byte(signed), signature) != nil {
		return "", ErrInvalid
	}
	if err = ctx.Err(); err != nil {
		return "", err
	}
	return signed + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}
