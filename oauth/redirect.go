package oauth

import (
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

func redirectURL(raw string) (*url.URL, bool) {
	if len(raw) == 0 || len(raw) > 1024 || !utf8.ValidString(raw) || strings.ContainsAny(raw, "#\\") {
		return nil, false
	}
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Opaque != "" || u.Fragment != "" {
		return nil, false
	}
	if port := u.Port(); port != "" {
		n, err := strconv.ParseUint(port, 10, 16)
		if err != nil || n == 0 {
			return nil, false
		}
	}
	return u, true
}
func httpsDocumentURL(raw string, clientID bool) bool {
	u, ok := redirectURL(raw)
	return ok && u.Scheme == "https" && u.Hostname() != "" && u.Host != "" && (!clientID || u.Port() == "") && !strings.HasSuffix(u.Host, ":")
}
func loopbackRedirect(raw string) bool {
	u, ok := redirectURL(raw)
	return ok && u.Scheme == "http" && u.Host != "" && !strings.HasSuffix(u.Host, ":") && (u.Hostname() == "127.0.0.1" || u.Hostname() == "::1")
}
func loopbackMatch(declared, actual string) bool {
	if !loopbackRedirect(declared) || !loopbackRedirect(actual) {
		return false
	}
	a, _ := url.Parse(declared)
	b, _ := url.Parse(actual)
	path := func(u *url.URL) string {
		if u.EscapedPath() == "" {
			return "/"
		}
		return u.EscapedPath()
	}
	return a.Hostname() == b.Hostname() && path(a) == path(b) && a.RawQuery == b.RawQuery && a.ForceQuery == b.ForceQuery
}
func virtualClient(id string) (string, []string, bool) {
	if len(id) == 0 || len(id) > 1024 || !utf8.ValidString(id) || strings.ContainsAny(id, "#\\") {
		return "", nil, false
	}
	u, err := url.Parse(id)
	if err != nil || u.Scheme != "http" || u.Host != "localhost" || u.User != nil || u.Opaque != "" || (u.EscapedPath() != "" && u.EscapedPath() != "/") {
		return "", nil, false
	}
	q, err := url.ParseQuery(u.RawQuery)
	if err != nil || len(q) > 2 {
		return "", nil, false
	}
	for name := range q {
		if name != "scope" && name != "redirect_uri" {
			return "", nil, false
		}
	}
	scope := "atproto"
	if values, found := q["scope"]; found {
		if len(values) != 1 || len(values[0]) > 1024 || !slices.Contains(strings.Fields(values[0]), "atproto") {
			return "", nil, false
		}
		scope = values[0]
	}
	redirects := q["redirect_uri"]
	if len(redirects) == 0 {
		redirects = []string{"http://127.0.0.1/", "http://[::1]/"}
	}
	if len(redirects) > 8 {
		return "", nil, false
	}
	for _, r := range redirects {
		if !loopbackRedirect(r) {
			return "", nil, false
		}
	}
	return scope, redirects, true
}
func validClientID(id string) bool {
	if httpsDocumentURL(id, true) {
		return true
	}
	_, _, ok := virtualClient(id)
	return ok
}
func validRedirect(clientID, application, raw string) bool {
	u, ok := redirectURL(raw)
	if !ok {
		return false
	}
	client, err := url.Parse(clientID)
	if err != nil {
		return false
	}
	if application == "web" {
		if !httpsDocumentURL(raw, false) {
			return false
		}
		if u.Port() != "" {
			port, _ := strconv.ParseUint(u.Port(), 10, 16)
			return port != 443
		}
		return true
	}
	if application != "native" {
		return false
	}
	if u.Scheme == "https" {
		origin, e := canonicalOrigin("https://" + u.Host)
		parent, err := canonicalOrigin("https://" + client.Host)
		return e == nil && err == nil && origin == parent
	}
	if u.Scheme == "http" || client.Scheme != "https" || net.ParseIP(client.Hostname()) != nil {
		return false
	}
	labels := strings.Split(strings.ToLower(client.Hostname()), ".")
	for i, j := 0, len(labels)-1; i < j; i, j = i+1, j-1 {
		labels[i], labels[j] = labels[j], labels[i]
	}
	scheme := strings.Join(labels, ".")
	suffix := raw[strings.IndexByte(raw, ':')+1:]
	return strings.EqualFold(u.Scheme, scheme) && u.Host == "" && strings.HasPrefix(suffix, "/") && !strings.HasPrefix(suffix, "//") && strings.HasPrefix(u.Path, "/")
}
func storedRedirect(b requestBinding) bool {
	_, declared, virtual := virtualClient(b.Client)
	if virtual {
		if b.Application != "native" {
			return false
		}
		for _, r := range declared {
			if loopbackMatch(r, b.Redirect) {
				return true
			}
		}
		return false
	}
	return validRedirect(b.Client, b.Application, b.Redirect)
}
func validResponseMode(mode string) bool { return mode == "" || mode == "query" || mode == "fragment" }
