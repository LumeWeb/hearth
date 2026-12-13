package core

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/syntax"
)

// The caller must separately select the source signing key from trusted DID
// evidence and atomically consume Hash once in the account-admission authority.
type ServiceAuthEvidence struct {
	ID   string
	Hash [32]byte
}

func VerifyServiceAuth(ctx context.Context, raw string, key atcrypto.PublicKey, issuer, audience syntax.DID, method syntax.NSID, now time.Time) (ServiceAuthEvidence, error) {
	if err := ctx.Err(); err != nil {
		return ServiceAuthEvidence{}, err
	}
	if key == nil || raw == "" || len(raw) > 4096 || now.IsZero() {
		return ServiceAuthEvidence{}, ErrInvalid
	}
	if _, err := syntax.ParseDID(issuer.String()); err != nil {
		return ServiceAuthEvidence{}, ErrInvalid
	}
	if _, err := syntax.ParseDID(audience.String()); err != nil {
		return ServiceAuthEvidence{}, ErrInvalid
	}
	if _, err := syntax.ParseNSID(method.String()); err != nil {
		return ServiceAuthEvidence{}, ErrInvalid
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return ServiceAuthEvidence{}, ErrDenied
	}
	decode := func(value string) ([]byte, error) {
		b, err := base64.RawURLEncoding.DecodeString(value)
		if err != nil || base64.RawURLEncoding.EncodeToString(b) != value {
			return nil, ErrDenied
		}
		return b, nil
	}
	header, err := decode(parts[0])
	if err != nil || len(header) > 256 || CheckObjectJSON(header, 8) != nil {
		return ServiceAuthEvidence{}, ErrDenied
	}
	payload, err := decode(parts[1])
	if err != nil || len(payload) > 2048 || CheckObjectJSON(payload, 8) != nil {
		return ServiceAuthEvidence{}, ErrDenied
	}
	signature, err := decode(parts[2])
	if err != nil || len(signature) != 64 {
		return ServiceAuthEvidence{}, ErrDenied
	}
	var h, c map[string]json.RawMessage
	if json.Unmarshal(header, &h) != nil || json.Unmarshal(payload, &c) != nil || len(h) != 2 || len(c) != 6 {
		return ServiceAuthEvidence{}, ErrDenied
	}
	var alg, typ, iss, aud, lxm, id string
	var issued, expiry int64
	if json.Unmarshal(h["alg"], &alg) != nil || json.Unmarshal(h["typ"], &typ) != nil || json.Unmarshal(c["iss"], &iss) != nil || json.Unmarshal(c["lxm"], &lxm) != nil || json.Unmarshal(c["jti"], &id) != nil || json.Unmarshal(c["iat"], &issued) != nil || json.Unmarshal(c["exp"], &expiry) != nil {
		return ServiceAuthEvidence{}, ErrDenied
	}
	if json.Unmarshal(c["aud"], &aud) != nil {
		var list []string
		if json.Unmarshal(c["aud"], &list) != nil || len(list) != 1 {
			return ServiceAuthEvidence{}, ErrDenied
		}
		aud = list[0]
	}
	expectedAlg := ""
	switch key.(type) {
	case *atcrypto.PublicKeyK256:
		expectedAlg = "ES256K"
	case *atcrypto.PublicKeyP256:
		expectedAlg = "ES256"
	default:
		return ServiceAuthEvidence{}, ErrInvalid
	}
	if alg != expectedAlg || typ != "JWT" || iss != issuer.String() || aud != audience.String() || lxm != method.String() || len(id) < 16 || len(id) > 128 || expiry <= issued || expiry-issued > 3600 || issued > now.Unix()+5 || expiry < now.Unix()-5 {
		return ServiceAuthEvidence{}, ErrDenied
	}
	for _, r := range id {
		asciiAlnum := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
		if !asciiAlnum && r != '-' && r != '_' {
			return ServiceAuthEvidence{}, ErrDenied
		}
	}
	if key.HashAndVerify([]byte(parts[0]+"."+parts[1]), signature) != nil {
		return ServiceAuthEvidence{}, ErrDenied
	}
	if err = ctx.Err(); err != nil {
		return ServiceAuthEvidence{}, err
	}
	return ServiceAuthEvidence{ID: id, Hash: sha256.Sum256([]byte(raw))}, nil
}
