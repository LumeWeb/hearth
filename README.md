# Hearth

Hearth is an embeddable Go library for a single-actor AT Protocol PDS. It owns
the signed-repository behavior, protocol and authorization rules, and mountable
HTTP/WebSocket adapters. The embedding host supplies content-addressed blocks,
transactional actor state, signing keys, credentials, preferences, published
identity evidence, event delivery, and network hosting.

```go
import (
    "go.lumeweb.com/hearth/core"
    "go.lumeweb.com/hearth/transport/http"
)
```

## Packages

- `core`: repository engine, actor acceptance, records, blobs, imports, and events.
- `transport/http`: mountable handlers for records, sync, blobs, preferences,
  app passwords, sessions, PLC operations, discovery, AppView calls, service
  auth, account admission, repository import, migration identity, and account
  lifecycle and status.
- `transport/websocket`: the `com.atproto.sync.subscribeRepos` upgrade handler.
- `stream`: accepted-event publication and cursor replay.
- `legacyauth`: an optional private credential authority for legacy sessions.
- `oauth`: optional OAuth authorization-server and resource-proof support.
- `plc`: bounded PLC operation signing, verification, and submission.
- `hostidentity`, `migrationidentity`, `preferences`: owner-authorized identity,
  migration, and private-state services.
- `appview`: signed AppView request forwarding.
- `validation/lexicon`: record validation against a local lexicon catalog.

Hearth has no root package. Import `core` and the domain packages directly.

## Design boundaries

Hearth does not choose SQL, Sia, a listener, or a key file. The host injects
storage and authority interfaces; Hearth verifies signed CARs and records,
enforces limits, and asks the authority to accept one conditional head at a
time. Public reads are path-shaped, and `#commit` events carry only changed MST
nodes and record values. Opening a repository does not scan its accepted state;
embeddings that want warm read caches can call `Repository.Prime` explicitly.

## Logging

Hearth has no package-level logger and does not write to stdout or stderr.
`transport/websocket.NewHandlerWithLogger` accepts a parent-configured
`*zap.Logger`; a nil logger uses `zap.NewNop()`. The host owns logger
construction, output, and level. `transport/websocket.NewHandler` keeps the
no-output default. Denied origin, authentication, policy, upgrade failure,
socket setup failure, and stalled consumer records log at warn; normal
cancellation and other transport errors log at debug. Authentication records
include the authenticator's error, so host authenticators must not put secrets
in those errors. A public endpoint can produce repeated denial records, so
configure sampling on the logger when needed.

## OAuth browser pages

`oauth.NewServer` serves the login, consent, and sessions pages with built-in
HTML templates. The host can replace a page or form partial with
`oauth.ServerConfig.BrowserTemplate`:

```go
import (
    "html/template"

    "go.lumeweb.com/hearth/oauth"
)

func newOAuthServer(cfg oauth.ServerConfig) (*oauth.Server, error) {
    cfg.BrowserTemplate = template.Must(template.New("host").Parse(`
        {{define "hearth/consent"}}
        <!doctype html><html><body>
        {{template "hearth/header" .}}
        <h1>Authorize {{.ClientID}}</h1>
        {{template "hearth/consent-form" .}}
        </body></html>
        {{end}}`))
    return oauth.NewServer(cfg)
}
```

Overrides are merged over the built-in templates, so a page can call the
default partials. The page templates are `hearth/login`, `hearth/consent`, and
`hearth/sessions`. The partials are `hearth/header`, `hearth/login-form`,
`hearth/consent-form`, and `hearth/sessions-list`. `oauth.DefaultBrowserTemplates()`
returns a standalone copy for programmatic changes.

`oauth.ServerConfig.Browser` is a full `oauth.BrowserRenderer` and takes
precedence over `BrowserTemplate`. It receives the same `oauth.BrowserPage`
data. Use it when the host needs to set response headers or serve assets.

`BrowserPage.Kind` is one of `oauth.BrowserPageLogin`,
`oauth.BrowserPageConsent`, or `oauth.BrowserPageSessions`. The page carries
`Kind`, `Actor`, `Action`, `ClientID`, `RequestURI`, `Scope`, `CSRF`, `Generic`,
and `Sessions`. `Generic` is true when the pending request is canonicalized to
`atproto transition:generic`; approving without `generic=yes` grants only
`atproto`.

Each form posts to `Action` as `application/x-www-form-urlencoded` with no query
string and sends each field once:

| Page | `action` | Other fields |
| --- | --- | --- |
| login | `login` | `csrf`, `request_uri`, `client_id`, `username`, `password` |
| consent | `approve` or `deny` | `csrf`, `request_uri`, `client_id`, optional `generic=yes` |
| sessions | `revoke` | `csrf`, `session` (`BrowserSession.ID` or `*`) |

Mount the handler on the configured issuer origin. The server rejects requests
whose `Host` is not the issuer host. Browser POSTs must carry the issuer in
`Origin`; the server rejects other origins. The sessions page requires an
existing owner browser session, and a cookieless request returns 401.

The server sets `Content-Type: text/html; charset=utf-8` and a default
`Content-Security-Policy` before rendering. The default policy is
`default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'`.
That policy blocks inline styles, scripts, and external assets, so a template
override cannot load its own CSS. Use `ServerConfig.Browser` when the host needs
to change the policy and serve assets. A renderer that replaces the policy must
keep `form-action 'self'` so forms can post to this origin. On the authorization
page, it must also keep the client's redirect source in `form-action` when the
redirect is stored.

`html/template` escapes page values. A custom renderer must escape them.

A successful login or revocation re-renders the resulting page. Approve and
deny reply with a 303 redirect instead.

## Development

Go 1.26.12 is required.

```sh
go vet ./...
go test ./...
go test -race ./...
```
