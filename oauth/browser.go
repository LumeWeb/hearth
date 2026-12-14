package oauth

import (
	"context"
	"crypto/subtle"
	"html/template"
	"net/http"
	"net/url"
	"strings"
)

const ownerCookie = "__Host-atproto-oauth-owner"
const ownerContentSecurityPolicy = "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

var ownerPage = template.Must(template.New("owner").Parse(`<!doctype html><html><head><title>OAuth authorization</title></head><body><h1>OAuth authorization</h1><p>Account: {{.Actor}}</p>{{if .Client}}<p>Client identity (full client_id): <code>{{.Client}}</code></p>{{end}}{{if .Login}}<form method="post" action="{{.Action}}"><input type="hidden" name="action" value="login"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="request_uri" value="{{.Request}}"><input type="hidden" name="client_id" value="{{.Client}}"><label>Owner username <input name="username" autocomplete="username" maxlength="256"></label><label>Password <input type="password" name="password" autocomplete="current-password" maxlength="1024"></label><button>Log in</button></form>{{else if .Request}}<p>Authentication-only (atproto) reveals account identity, not private data or write/proxy authority.</p>{{if .Generic}}<p>Optional broad permission: record writes, uploads, preferences and supported proxy operations. Excludes direct messages and account management. This is not least privilege.</p>{{end}}<form method="post" action="/oauth/authorize"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="request_uri" value="{{.Request}}"><input type="hidden" name="client_id" value="{{.Client}}">{{if .Generic}}<label><input type="checkbox" name="generic" value="yes">Allow broad transition:generic permissions</label>{{end}}<button name="action" value="approve">Approve</button><button name="action" value="deny">Deny</button></form>{{else}}<h2>Active sessions</h2>{{range .Sessions}}<form method="post" action="/oauth/sessions"><p><code>{{.Client}}</code> — {{.Scope}}</p><input type="hidden" name="csrf" value="{{$.CSRF}}"><input type="hidden" name="session" value="{{.ID}}"><button name="action" value="revoke">Revoke</button></form>{{end}}<form method="post" action="/oauth/sessions"><input type="hidden" name="csrf" value="{{.CSRF}}"><input type="hidden" name="session" value="*"><button name="action" value="revoke">Revoke all</button></form>{{end}}</body></html>`))

type pageSession struct{ ID, Client, Scope string }
type pageData struct {
	Actor, Action, Client, Request, CSRF string
	Login, Generic                       bool
	Sessions                             []pageSession
}

func authorizationContentSecurityPolicy(b requestBinding) string {
	if !storedRedirect(b) {
		return ownerContentSecurityPolicy
	}
	u, ok := redirectURL(b.Redirect)
	if !ok {
		return ownerContentSecurityPolicy
	}
	source := u.Scheme + ":"
	switch u.Scheme {
	case "https":
		var err error
		source, err = canonicalOrigin("https://" + u.Host)
		if err != nil {
			return ownerContentSecurityPolicy
		}
	case "http":
		source += "//" + u.Host
	}
	for _, r := range source {
		asciiAlnum := r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9'
		if !asciiAlnum && !strings.ContainsRune("-.:/[]", r) {
			return ownerContentSecurityPolicy
		}
	}
	return strings.Replace(ownerContentSecurityPolicy, "form-action 'self'", "form-action 'self' "+source, 1)
}
func browserHash(r *http.Request) string {
	var value string
	count := 0
	for _, cookie := range r.Cookies() {
		if cookie.Name == ownerCookie {
			count++
			value = cookie.Value
		}
	}
	if count != 1 || !validDigest(value) {
		return ""
	}
	return digest([]byte(value))
}
func (s *Server) findBrowser(ctx context.Context, hash string) (browserRecord, error) {
	v, err := s.readState(ctx)
	if err != nil {
		return browserRecord{}, err
	}
	if v.Service != nil {
		for _, b := range v.Service.Browsers {
			if b.Hash == hash && b.Until > s.proof.config.Clock().Unix() {
				return b, nil
			}
		}
	}
	return browserRecord{}, ErrInvalidToken
}
func (s *Server) pending(ctx context.Context, uri, client string) (pendingRecord, error) {
	handle, ok := requestHandle(uri)
	if !ok {
		return pendingRecord{}, invalidRequest
	}
	v, err := s.readState(ctx)
	if err != nil {
		return pendingRecord{}, err
	}
	if v.Service != nil {
		for _, p := range v.Service.Pending {
			if p.Hash == digest([]byte(handle)) && p.Binding.Client == client && p.Until > s.proof.config.Clock().Unix() {
				return p, nil
			}
		}
	}
	return pendingRecord{}, invalidRequest
}
func liveOwner(st *serviceState, hash, csrf string, now int64) bool {
	for _, b := range st.Browsers {
		if b.Hash == hash && b.CSRF == csrf && b.Owner && b.Until > now {
			return true
		}
	}
	return false
}
func (s *Server) browser(w http.ResponseWriter, r *http.Request) {
	if r.Method != "GET" && r.Method != "POST" {
		http.Error(w, "method", http.StatusMethodNotAllowed)
		return
	}
	var form url.Values
	var err error
	if r.Method == "POST" {
		if origin := r.Header.Values("Origin"); len(origin) != 1 || origin[0] != s.proof.config.Issuer {
			http.Error(w, "origin", http.StatusForbidden)
			return
		}
		form, err = readForm(w, r)
		if err != nil {
			http.Error(w, "invalid form", http.StatusBadRequest)
			return
		}
	} else {
		form, err = url.ParseQuery(r.URL.RawQuery)
		if err != nil || len(form) > 2 {
			http.Error(w, "invalid query", http.StatusBadRequest)
			return
		}
		for _, values := range form {
			if len(values) != 1 || len(values[0]) > 2048 {
				http.Error(w, "invalid query", http.StatusBadRequest)
				return
			}
		}
	}
	uri, client := form.Get("request_uri"), form.Get("client_id")
	if r.URL.Path == "/oauth/sessions" {
		if r.Method == "GET" && len(form) != 0 {
			http.Error(w, "invalid query", http.StatusBadRequest)
			return
		}
		uri = ""
		client = ""
	}
	var pending pendingRecord
	if r.URL.Path == "/oauth/authorize" {
		pending, err = s.pending(r.Context(), uri, client)
		if err != nil {
			http.Error(w, "invalid authorization request", http.StatusBadRequest)
			return
		}
	}
	hash := browserHash(r)
	browser, err := s.findBrowser(r.Context(), hash)
	if err != nil && err != ErrInvalidToken {
		http.Error(w, "state unavailable", http.StatusServiceUnavailable)
		return
	}
	if r.Method == "GET" && err == ErrInvalidToken {
		if r.URL.Path != "/oauth/authorize" {
			http.Error(w, "invalid browser session", http.StatusUnauthorized)
			return
		}
		cookie, e := randomDigest()
		if e != nil {
			http.Error(w, "entropy", http.StatusServiceUnavailable)
			return
		}
		csrf, e := randomDigest()
		if e != nil {
			http.Error(w, "entropy", http.StatusServiceUnavailable)
			return
		}
		hash = digest([]byte(cookie))
		e = s.proof.change(r.Context(), func(v *state, now int64) error {
			if v.Service == nil {
				v.Service = &serviceState{Version: 1}
			}
			pruneService(v.Service, now)
			if len(v.Service.Browsers) >= maxBrowsers {
				return ErrCapacity
			}
			browser = browserRecord{Hash: hash, CSRF: csrf, Until: now + 900}
			v.Service.Browsers = append(v.Service.Browsers, browser)
			return nil
		})
		if e != nil {
			http.Error(w, "state unavailable", http.StatusServiceUnavailable)
			return
		}
		http.SetCookie(w, &http.Cookie{Name: ownerCookie, Value: cookie, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: 900})
	} else if err != nil {
		http.Error(w, "invalid browser session", http.StatusForbidden)
		return
	}
	if r.Method == "POST" {
		if subtle.ConstantTimeCompare([]byte(form.Get("csrf")), []byte(browser.CSRF)) != 1 {
			http.Error(w, "csrf", http.StatusForbidden)
			return
		}
		switch form.Get("action") {
		case "login":
			if len(form.Get("username")) > 256 || len(form.Get("password")) == 0 || len(form.Get("password")) > 1024 {
				http.Error(w, "login failed", http.StatusForbidden)
				return
			}
			actor, e := s.authenticate(r.Context(), form.Get("username"), form.Get("password"))
			if e != nil || actor != s.proof.config.Actor {
				http.Error(w, "login failed", http.StatusForbidden)
				return
			}
			e = s.proof.change(r.Context(), func(v *state, now int64) error {
				if v.Service == nil {
					return ErrInvalidToken
				}
				for i := range v.Service.Browsers {
					b := &v.Service.Browsers[i]
					if b.Hash == hash && b.CSRF == browser.CSRF && b.Until > now {
						b.Owner = true
						browser = *b
						return nil
					}
				}
				return ErrInvalidToken
			})
			if e != nil {
				http.Error(w, "state unavailable", http.StatusServiceUnavailable)
				return
			}
		case "approve", "deny":
			if r.URL.Path != "/oauth/authorize" || !browser.Owner {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			code, e := randomDigest()
			if e != nil {
				http.Error(w, "entropy", http.StatusServiceUnavailable)
				return
			}
			var binding requestBinding
			e = s.proof.change(r.Context(), func(v *state, now int64) error {
				if v.Service == nil || !liveOwner(v.Service, hash, browser.CSRF, now) {
					return ErrInvalidToken
				}
				handle, _ := requestHandle(uri)
				for i, p := range v.Service.Pending {
					if p.Hash == digest([]byte(handle)) && p.Binding.Client == client && p.Until > now {
						binding = p.Binding
						if form.Get("action") == "approve" {
							if len(v.Service.Codes) >= maxCodes {
								return ErrCapacity
							}
							if form.Get("generic") != "yes" {
								binding.Scope = "atproto"
							}
							v.Service.Codes = append(v.Service.Codes, codeRecord{Hash: digest([]byte(code)), Binding: binding, Until: now + 60})
						}
						v.Service.Pending = append(v.Service.Pending[:i], v.Service.Pending[i+1:]...)
						return nil
					}
				}
				return invalidRequest
			})
			if e != nil {
				http.Error(w, "authorization unavailable", http.StatusBadRequest)
				return
			}
			location, e := codeCallbackURL(binding, s.proof.config.Issuer, code, form.Get("action") == "deny")
			if e != nil {
				http.Error(w, "authorization unavailable", http.StatusServiceUnavailable)
				return
			}
			w.Header().Set("Content-Security-Policy", authorizationContentSecurityPolicy(binding))
			http.Redirect(w, r, location, http.StatusSeeOther)
			return
		case "revoke":
			if r.URL.Path != "/oauth/sessions" || !browser.Owner {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			e := s.proof.change(r.Context(), func(v *state, now int64) error {
				if v.Service == nil || !liveOwner(v.Service, hash, browser.CSRF, now) {
					return ErrInvalidToken
				}
				for i := range v.Service.Families {
					if form.Get("session") == "*" || v.Service.Families[i].ID == form.Get("session") {
						v.Service.Families[i].Revoked = true
					}
				}
				return nil
			})
			if e != nil {
				http.Error(w, "state unavailable", http.StatusServiceUnavailable)
				return
			}
		default:
			http.Error(w, "invalid action", http.StatusBadRequest)
			return
		}
	}
	if r.URL.Path == "/oauth/authorize" {
		w.Header().Set("Content-Security-Policy", authorizationContentSecurityPolicy(pending.Binding))
	}
	data := pageData{Actor: s.proof.config.Actor.String(), Action: r.URL.Path, Client: client, Request: uri, CSRF: browser.CSRF, Login: !browser.Owner, Generic: pending.Binding.Scope == "atproto transition:generic"}
	if r.URL.Path == "/oauth/sessions" && browser.Owner {
		v, e := s.readState(r.Context())
		if e != nil {
			http.Error(w, "state unavailable", http.StatusServiceUnavailable)
			return
		}
		if v.Service != nil {
			for _, f := range v.Service.Families {
				if !f.Revoked && f.Until > s.proof.config.Clock().Unix() {
					data.Sessions = append(data.Sessions, pageSession{f.ID, f.Client, f.Scope})
				}
			}
		}
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	if e := ownerPage.Execute(w, data); e != nil {
		return
	}
}
