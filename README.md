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

## Development

Go 1.26.12 is required.

```sh
go vet ./...
go test ./...
go test -race ./...
```
