package oauth

import (
	"bytes"
	"html/template"
	"net/http"

	"github.com/bluesky-social/indigo/atproto/syntax"
)

// BrowserPageKind identifies the page a BrowserRenderer must write.
type BrowserPageKind string

const (
	// BrowserPageLogin asks the owner to authenticate.
	BrowserPageLogin BrowserPageKind = "login"
	// BrowserPageConsent asks the owner to approve or deny authorization.
	BrowserPageConsent BrowserPageKind = "consent"
	// BrowserPageSessions lists live grants the owner can revoke.
	BrowserPageSessions BrowserPageKind = "sessions"
)

// BrowserSession is a live grant shown on the sessions page.
type BrowserSession struct {
	ID       string
	ClientID string
	Scope    string
}

// BrowserPage is the data for one browser-facing OAuth page.
//
// Login forms post to Action with the fields action=login, csrf, request_uri,
// client_id, username, and password. Consent forms post to Action with
// action=approve or action=deny, csrf, request_uri, client_id, and optional
// generic=yes. Revocation forms post to Action with action=revoke, csrf, and
// session, where session is a BrowserSession.ID or "*" for all sessions. Every
// post must use application/x-www-form-urlencoded, must target Action with no
// query string, and must send each field once. Every post must carry exactly one
// Origin header equal to the configured issuer. The server rejects bodies over
// 16 KiB, more than 24 fields, repeated fields, and fields over 8192 bytes.
type BrowserPage struct {
	Kind       BrowserPageKind
	Actor      syntax.DID
	Action     string // request path used as the form target
	ClientID   string
	RequestURI string
	// Scope is the canonical scope of the pending request. It is empty on the
	// sessions page; use BrowserSession.Scope there.
	Scope string
	CSRF  string
	// Generic reports that the pending request was canonicalized to
	// atproto transition:generic. Approving without generic=yes grants only
	// atproto.
	Generic  bool
	Sessions []BrowserSession
}

// BrowserRenderer writes one browser-facing OAuth page. The server sets the
// Content-Type and a strict Content-Security-Policy before calling it; a
// renderer may replace either header to serve its own assets. A successful
// login or revocation re-renders the resulting page with status 200. Approve
// and deny reply with a 303 redirect and do not call the renderer.
type BrowserRenderer func(http.ResponseWriter, *http.Request, BrowserPage)

const browserTemplateSource = `
{{define "hearth/header"}}<p>Account: {{.Actor}}</p>{{if .ClientID}}<p>Client identity (full client_id): <code>{{.ClientID}}</code></p>{{end}}{{end}}
{{define "hearth/login"}}<!doctype html><html><head><title>OAuth authorization</title></head><body><h1>OAuth authorization</h1>{{template "hearth/header" .}}{{template "hearth/login-form" .}}</body></html>{{end}}
{{define "hearth/login-form"}}<form method="post" action="{{.Action}}"><input type="hidden" name="action" value="login"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="request_uri" value="{{.RequestURI}}"><input type="hidden" name="client_id" value="{{.ClientID}}"><label>Owner username <input name="username" autocomplete="username" maxlength="256"></label><label>Password <input type="password" name="password" autocomplete="current-password" maxlength="1024"></label><button>Log in</button></form>{{end}}
{{define "hearth/consent"}}<!doctype html><html><head><title>OAuth authorization</title></head><body><h1>OAuth authorization</h1>{{template "hearth/header" .}}<p>Authentication-only (atproto) reveals account identity, not private data or write/proxy authority.</p>{{if .Generic}}<p>Optional broad permission: record writes, uploads, preferences and supported proxy operations. Excludes direct messages and account management. This is not least privilege.</p>{{end}}{{template "hearth/consent-form" .}}</body></html>{{end}}
{{define "hearth/consent-form"}}<form method="post" action="{{.Action}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="request_uri" value="{{.RequestURI}}"><input type="hidden" name="client_id" value="{{.ClientID}}">{{if .Generic}}<label><input type="checkbox" name="generic" value="yes">Allow broad transition:generic permissions</label>{{end}}<button name="action" value="approve">Approve</button><button name="action" value="deny">Deny</button></form>{{end}}
{{define "hearth/sessions"}}<!doctype html><html><head><title>OAuth authorization</title></head><body><h1>OAuth authorization</h1>{{template "hearth/header" .}}<h2>Active sessions</h2>{{template "hearth/sessions-list" .}}</body></html>{{end}}
{{define "hearth/sessions-list"}}{{range .Sessions}}<form method="post" action="{{$.Action}}"><p><code>{{.ClientID}}</code> - {{.Scope}}</p><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="session" value="{{.ID}}"><button name="action" value="revoke">Revoke</button></form>{{end}}<form method="post" action="{{.Action}}"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="session" value="*"><button name="action" value="revoke">Revoke all</button></form>{{end}}
`

var defaultBrowserTemplates = template.Must(template.New("hearth").Parse(browserTemplateSource))

// DefaultBrowserTemplates returns a copy of the built-in page templates.
// Page templates are "hearth/login", "hearth/consent", and "hearth/sessions".
// The forms are "hearth/login-form", "hearth/consent-form", and
// "hearth/sessions-list"; "hearth/header" renders the actor and client.
func DefaultBrowserTemplates() *template.Template {
	return template.Must(template.New("hearth").Parse(browserTemplateSource))
}

// DefaultBrowserRenderer writes the minimal HTML pages used when
// ServerConfig.Browser and ServerConfig.BrowserTemplate are nil.
func DefaultBrowserRenderer(w http.ResponseWriter, _ *http.Request, page BrowserPage) {
	writeBrowserPage(w, defaultBrowserTemplates, page)
}

func writeBrowserPage(w http.ResponseWriter, templates *template.Template, page BrowserPage) {
	var body bytes.Buffer
	if err := templates.ExecuteTemplate(&body, browserTemplateName(page.Kind), page); err != nil {
		http.Error(w, "render", http.StatusInternalServerError)
		return
	}
	_, _ = w.Write(body.Bytes())
}

func browserTemplateName(kind BrowserPageKind) string {
	return "hearth/" + string(kind)
}

func mergeBrowserTemplates(overrides *template.Template) (*template.Template, error) {
	merged, err := overrides.Clone()
	if err != nil {
		return nil, err
	}
	for _, t := range overrides.Templates() {
		if t.Tree == nil {
			continue
		}
		if _, err := merged.AddParseTree(t.Name(), t.Tree.Copy()); err != nil {
			return nil, err
		}
	}
	for _, t := range DefaultBrowserTemplates().Templates() {
		if t.Tree == nil || merged.Lookup(t.Name()) != nil {
			continue
		}
		if _, err := merged.AddParseTree(t.Name(), t.Tree.Copy()); err != nil {
			return nil, err
		}
	}
	return merged, nil
}

func browserTemplateRenderer(templates *template.Template) BrowserRenderer {
	return func(w http.ResponseWriter, _ *http.Request, page BrowserPage) {
		writeBrowserPage(w, templates, page)
	}
}
