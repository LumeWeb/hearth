// Package identitycheck checks hosted DID documents against handle evidence.
package identitycheck

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/url"
	"strings"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/bluesky-social/indigo/atproto/identity"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/internal/strictjson"
)

var ErrInvalid = errors.New("invalid hosted identity")

// Claim contains the identity bound to the local repository, not publication
// evidence by itself.
type Claim struct {
	DID           syntax.DID
	Handle        syntax.Handle
	Endpoint      string
	RepoPublicKey string
}

// Directory supplies independent forward-handle evidence after the current
// DID document has passed the local identity checks.
type Directory interface {
	ResolveHandle(context.Context, syntax.Handle) (syntax.DID, error)
}

// Inspect distinguishes a missing publication alias or forward-handle match
// from a malformed DID document and from directory failures.
func Inspect(ctx context.Context, claim Claim, document []byte, handles Directory) (bool, error) {
	if handles == nil {
		return false, ErrInvalid
	}
	alias, err := checkDocument(ctx, claim, document)
	if err != nil || !alias {
		return false, err
	}
	resolved, err := handles.ResolveHandle(ctx, claim.Handle)
	if errors.Is(err, identity.ErrHandleNotFound) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if err = ctx.Err(); err != nil {
		return false, err
	}
	return resolved == claim.DID, nil
}

func checkDocument(ctx context.Context, claim Claim, raw []byte) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if len(raw) == 0 || len(raw) > 256<<10 {
		return false, ErrInvalid
	}
	if _, err := syntax.ParseDID(claim.DID.String()); err != nil || claim.DID.Method() != "plc" && claim.DID.Method() != "web" {
		return false, ErrInvalid
	}
	handle, err := syntax.ParseHandle(claim.Handle.String())
	if err != nil || handle.Normalize() != claim.Handle || handle.IsInvalidHandle() || !handle.AllowedTLD() {
		return false, ErrInvalid
	}
	endpoint, err := url.Parse(claim.Endpoint)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil || endpoint.RawQuery != "" || endpoint.Fragment != "" || endpoint.Path != "" || endpoint.RawPath != "" || endpoint.String() != claim.Endpoint || net.ParseIP(endpoint.Hostname()) != nil || endpoint.Hostname() == "localhost" || strings.HasSuffix(endpoint.Hostname(), ".localhost") || strings.HasSuffix(endpoint.Hostname(), ".test") {
		return false, ErrInvalid
	}
	pub, err := atcrypto.ParsePublicDIDKey(claim.RepoPublicKey)
	if err != nil || pub.DIDKey() != claim.RepoPublicKey {
		return false, ErrInvalid
	}
	switch pub.(type) {
	case *atcrypto.PublicKeyK256, *atcrypto.PublicKeyP256:
	default:
		return false, ErrInvalid
	}
	if !strictjson.ValidObject(raw, 16) {
		return false, ErrInvalid
	}
	var doc identity.DIDDocument
	if json.Unmarshal(raw, &doc) != nil || doc.DID != claim.DID {
		return false, ErrInvalid
	}
	keys, services, aliases := 0, 0, 0
	for _, method := range doc.VerificationMethod {
		if method.ID != "#atproto" && method.ID != claim.DID.String()+"#atproto" {
			continue
		}
		keys++
		if method.Controller != claim.DID.String() {
			return false, ErrInvalid
		}
		parsed := identity.ParseIdentity(&doc)
		identityKey, err := parsed.PublicKey()
		if err != nil || identityKey.DIDKey() != pub.DIDKey() {
			return false, ErrInvalid
		}
	}
	for _, service := range doc.Service {
		if service.ID != "#atproto_pds" && service.ID != claim.DID.String()+"#atproto_pds" {
			continue
		}
		services++
		if service.Type != "AtprotoPersonalDataServer" || service.ServiceEndpoint != claim.Endpoint {
			return false, ErrInvalid
		}
	}
	for _, alias := range doc.AlsoKnownAs {
		u, err := url.Parse(alias)
		if err != nil || u.Scheme == "" || strings.ContainsAny(alias, " \t\r\n") {
			return false, ErrInvalid
		}
		if u.Scheme == "at" {
			if _, err = syntax.ParseATURI(alias); err != nil {
				return false, ErrInvalid
			}
		}
		if alias == "at://"+claim.Handle.String() {
			aliases++
		}
	}
	if keys != 1 || services != 1 || aliases > 1 {
		return false, ErrInvalid
	}
	return aliases == 1, ctx.Err()
}
