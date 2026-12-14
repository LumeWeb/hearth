package oauth

import (
	"context"
	"errors"
	"html/template"

	"github.com/bluesky-social/indigo/atproto/syntax"
)

var ErrInvalidToken = errors.New("oauth: invalid token or grant")

// ErrInvalidBrowserTemplate reports a template set that cannot be merged.
var ErrInvalidBrowserTemplate = errors.New("oauth: invalid browser template")

type OwnerAuthenticator func(context.Context, string, string) (syntax.DID, error)
type ServerConfig struct {
	Proof        Config
	Authenticate OwnerAuthenticator
	Documents    DocumentFetcher
	Handle       string
	// Browser renders browser-facing OAuth pages and takes precedence over
	// BrowserTemplate.
	Browser BrowserRenderer
	// BrowserTemplate overrides named page and form templates. Overrides are
	// merged over the built-in set and receive the same BrowserPage data. It is
	// used when Browser is nil. See DefaultBrowserTemplates.
	BrowserTemplate *template.Template
}

func NewServer(c ServerConfig) (*Server, error) {
	if c.Authenticate == nil || c.Documents == nil {
		return nil, ErrInvalidProof
	}
	a, err := New(c.Proof)
	if err != nil {
		return nil, err
	}
	if c.Handle != "" {
		handle, err := syntax.ParseHandle(c.Handle)
		if err != nil || handle.String() != c.Handle {
			return nil, ErrInvalidProof
		}
	}
	browser := c.Browser
	if browser == nil {
		if c.BrowserTemplate != nil {
			templates, err := mergeBrowserTemplates(c.BrowserTemplate)
			if err != nil {
				return nil, ErrInvalidBrowserTemplate
			}
			browser = browserTemplateRenderer(templates)
		} else {
			browser = DefaultBrowserRenderer
		}
	}
	return &Server{proof: a, documents: c.Documents, authenticate: c.Authenticate, handle: c.Handle, renderBrowser: browser}, nil
}
func (s *Server) CurrentNonce(ctx context.Context, role Role) (string, error) {
	if s == nil || s.proof == nil {
		return "", ErrCorrupt
	}
	return s.proof.Nonce(ctx, role)
}
func (s *Server) Reset(ctx context.Context) error {
	if s == nil || s.proof == nil {
		return ErrCorrupt
	}
	return s.proof.Reset(ctx)
}
func (s *Server) Actor() syntax.DID {
	if s == nil || s.proof == nil {
		return ""
	}
	return s.proof.config.Actor
}

// A Grant is only a live OAuth reference. Protected operations must recheck
// the grant, actor phase and authorization policy at their execution boundary.
type Grant struct {
	Reference       string
	Subject         syntax.DID
	ClientID, Scope string
}
