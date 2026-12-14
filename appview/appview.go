package appview

import (
	"context"
	"encoding/json"
	"errors"
	hearth "go.lumeweb.com/hearth/core"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
)

var ErrUpstream = errors.New("upstream AppView unavailable")

type AppViewAuthorizer interface {
	AuthorizeWrite(context.Context, hearth.Principal, syntax.DID) error
}
type AppViewClient interface {
	Do(*http.Request) (*http.Response, error)
}
type AppViewResponse struct {
	Status                   int
	Body                     []byte
	ContentLabelers, RepoRev string
}

// The injected client must enforce verified TLS, public-address dialing, no
// environmental proxy and no redirects.
type AppViewService struct {
	actor, audience syntax.DID
	origin          string
	signer          hearth.Signer
	policy          AppViewAuthorizer
	client          AppViewClient
}

func NewAppViewService(actor, audience syntax.DID, origin string, signer hearth.Signer, policy AppViewAuthorizer, client AppViewClient) (*AppViewService, error) {
	if _, err := syntax.ParseDID(actor.String()); err != nil {
		return nil, hearth.ErrInvalid
	}
	if _, err := syntax.ParseDID(audience.String()); err != nil {
		return nil, hearth.ErrInvalid
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Opaque != "" || parsed.String() != origin || net.ParseIP(parsed.Hostname()) != nil || parsed.Hostname() == "localhost" || strings.HasSuffix(parsed.Hostname(), ".localhost") || strings.HasSuffix(parsed.Hostname(), ".test") {
		return nil, hearth.ErrInvalid
	}
	host, err := syntax.ParseHandle(parsed.Hostname())
	if err != nil || !host.AllowedTLD() || signer == nil || policy == nil || client == nil {
		return nil, hearth.ErrInvalid
	}
	return &AppViewService{actor: actor, audience: audience, origin: origin, signer: signer, policy: policy, client: client}, nil
}
func (s *AppViewService) Get(ctx context.Context, who hearth.Principal, method syntax.NSID, rawQuery string, proxyHeaders []string, acceptLabelers, language string) (AppViewResponse, error) {
	if err := ctx.Err(); err != nil {
		return AppViewResponse{}, err
	}
	if s == nil || s.signer == nil || s.policy == nil || s.client == nil {
		return AppViewResponse{}, hearth.ErrInvalid
	}
	if _, err := syntax.ParseNSID(method.String()); err != nil || !strings.HasPrefix(method.String(), "app.bsky.") {
		return AppViewResponse{}, hearth.ErrDenied
	}
	if len(rawQuery) > 8192 {
		return AppViewResponse{}, hearth.ErrInvalid
	}
	if _, err := url.ParseQuery(rawQuery); err != nil {
		return AppViewResponse{}, hearth.ErrInvalid
	}
	if len(proxyHeaders) > 1 || len(proxyHeaders) == 1 && proxyHeaders[0] != s.audience.String()+"#bsky_appview" {
		return AppViewResponse{}, hearth.ErrDenied
	}
	if len(acceptLabelers) > 1024 || len(language) > 256 || strings.ContainsAny(acceptLabelers, "\r\n\x00") || strings.ContainsAny(language, "\r\n\x00") {
		return AppViewResponse{}, hearth.ErrInvalid
	}
	if who.Subject != s.actor || who.Proof == "" {
		return AppViewResponse{}, hearth.ErrDenied
	}
	if err := s.policy.AuthorizeWrite(ctx, who, s.actor); err != nil {
		return AppViewResponse{}, err
	}
	jwt, err := hearth.SignServiceAuth(ctx, s.signer, s.actor, s.audience, method, time.Minute)
	if err != nil {
		return AppViewResponse{}, err
	}
	if err = s.policy.AuthorizeWrite(ctx, who, s.actor); err != nil {
		return AppViewResponse{}, err
	}
	if err = ctx.Err(); err != nil {
		return AppViewResponse{}, err
	}
	endpoint, err := url.Parse(s.origin + "/xrpc/" + method.String())
	if err != nil {
		return AppViewResponse{}, hearth.ErrInvalid
	}
	endpoint.RawQuery = rawQuery
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return AppViewResponse{}, err
	}
	req.Header.Set("Authorization", "Bearer "+jwt)
	if acceptLabelers != "" {
		req.Header.Set("Atproto-Accept-Labelers", acceptLabelers)
	}
	if language != "" {
		req.Header.Set("Accept-Language", language)
	}
	response, err := s.client.Do(req)
	if err != nil {
		if response != nil && response.Body != nil {
			_ = response.Body.Close()
		}
		return AppViewResponse{}, ErrUpstream
	}
	if response == nil || response.Body == nil {
		return AppViewResponse{}, ErrUpstream
	}
	// A close error cannot change the already-read and validated response body.
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < 200 || response.StatusCode > 599 || response.StatusCode >= 300 && response.StatusCode < 400 {
		return AppViewResponse{}, ErrUpstream
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, (8<<20)+1))
	if err != nil || len(body) > 8<<20 || !json.Valid(body) || ctx.Err() != nil {
		return AppViewResponse{}, ErrUpstream
	}
	labels, rev := response.Header.Get("Atproto-Content-Labelers"), response.Header.Get("Atproto-Repo-Rev")
	if len(labels) > 4096 || len(rev) > 256 || strings.ContainsAny(labels, "\r\n\x00") || strings.ContainsAny(rev, "\r\n\x00") {
		return AppViewResponse{}, ErrUpstream
	}
	return AppViewResponse{Status: response.StatusCode, Body: body, ContentLabelers: labels, RepoRev: rev}, nil
}
