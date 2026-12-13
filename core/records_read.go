package core

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"slices"
	"sort"

	"github.com/bluesky-social/indigo/atproto/atdata"
	indigorepo "github.com/bluesky-social/indigo/atproto/repo"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	car "github.com/ipld/go-car"
	carutil "github.com/ipld/go-car/util"
)

// RecordView is selected from a currently accepted signed repository. The
// caller owns JSON; a read never revalidates against today's mutable schemas.
type RecordView struct {
	Path string
	CID  cid.Cid
	JSON json.RawMessage
}

type RecordQuery struct {
	Collection syntax.NSID
	Limit      int
	Reverse    bool
	Cursor     string
}

type RecordPage struct {
	Head    Head
	Records []RecordView
	Cursor  string
}

type recordCursor struct {
	Version    int              `json:"v"`
	DID        syntax.DID       `json:"did"`
	Collection syntax.NSID      `json:"collection"`
	Reverse    bool             `json:"reverse"`
	Key        syntax.RecordKey `json:"key"`
}

// headSnapshot is the constant-size part of a selected snapshot. An
// embedding that can answer a head read without materialising every record
// may implement HeadAuthority; otherwise Hearth falls back to Current.
// CurrentHead is optional. Implementations must return the same selected head
// as Current, with Records allowed to be nil.
type HeadAuthority interface {
	CurrentHead(context.Context) (Snapshot, error)
}

func (r *Repository) currentHead(ctx context.Context) (Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	if r == nil || r.authority == nil || r.blocks == nil || r.signer == nil {
		return Snapshot{}, ErrInvalid
	}
	var current Snapshot
	var err error
	if head, ok := r.authority.(HeadAuthority); ok {
		current, err = head.CurrentHead(ctx)
	} else {
		current, err = r.authority.Current(ctx)
	}
	if err != nil {
		return Snapshot{}, err
	}
	return current, ctx.Err()
}

func (r *Repository) currentSigned(ctx context.Context) (Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	if r == nil || r.authority == nil || r.blocks == nil || r.signer == nil {
		return Snapshot{}, ErrInvalid
	}
	current, err := r.authority.Current(ctx)
	if err != nil {
		return Snapshot{}, err
	}
	if _, _, err = r.verifiedCommit(ctx, current); err != nil {
		return Snapshot{}, err
	}
	return current, ctx.Err()
}

// currentVerified returns the selected head and its verified commit. It
// prefers the optional constant-size head read.
func (r *Repository) currentVerified(ctx context.Context) (Snapshot, indigorepo.Commit, []byte, error) {
	current, err := r.currentHead(ctx)
	if err != nil {
		return Snapshot{}, indigorepo.Commit{}, nil, err
	}
	commit, signed, err := r.verifiedCommit(ctx, current)
	if err != nil {
		return Snapshot{}, indigorepo.Commit{}, nil, err
	}
	return current, commit, signed, ctx.Err()
}

// currentSignedCAR is retained for callers that need a verified full export
// (account status and import admission). Ordinary record and head reads never
// use it.
func (r *Repository) currentSignedCAR(ctx context.Context) (Snapshot, []byte, error) {
	current, err := r.currentSigned(ctx)
	if err != nil {
		return Snapshot{}, nil, err
	}
	archive, err := r.exportSelected(ctx, current)
	if err != nil {
		return Snapshot{}, nil, err
	}
	return current, archive, ctx.Err()
}

func (r *Repository) readSelected(ctx context.Context, s Snapshot, path string) (RecordView, error) {
	id, found := s.Records[path]
	if !found {
		return RecordView{}, ErrNotFound
	}
	return r.readRecordAt(ctx, path, id)
}

func (r *Repository) readRecordAt(ctx context.Context, path string, id cid.Cid) (RecordView, error) {
	collection, _, err := syntax.ParseRepoPath(path)
	if err != nil {
		return RecordView{}, ErrInvalid
	}
	raw, err := r.checkedBlock(ctx, id)
	if err != nil {
		return RecordView{}, err
	}
	actual, err := blockCID(raw)
	if err != nil || !actual.Equals(id) || len(raw) > 1<<20 {
		return RecordView{}, ErrInvalid
	}
	obj, err := atdata.UnmarshalCBOR(raw)
	if err != nil || obj["$type"] != collection.String() {
		return RecordView{}, ErrInvalid
	}
	canonical, err := atdata.MarshalCBOR(obj)
	if err != nil || !bytes.Equal(canonical, raw) {
		return RecordView{}, fmt.Errorf("%w: noncanonical record bytes", ErrInvalid)
	}
	jsonBytes, err := json.Marshal(obj)
	if err != nil || len(jsonBytes) > 2<<20 || CheckObjectJSON(jsonBytes, 32) != nil {
		return RecordView{}, ErrInvalid
	}
	return RecordView{Path: path, CID: id, JSON: jsonBytes}, ctx.Err()
}

func (r *Repository) GetHead(ctx context.Context) (Head, error) {
	selected, _, _, err := r.currentVerified(ctx)
	if err != nil {
		return Head{}, err
	}
	return selected.Head, nil
}

// GetRecordProof returns a path-minimal signed current CAR rooted at the
// selected commit. The included MST nodes prove inclusion or absence; the
// record block is included only when the path exists.
func (r *Repository) GetRecordProof(ctx context.Context, path string) ([]byte, error) {
	if _, _, err := syntax.ParseRepoPath(path); err != nil {
		return nil, ErrInvalid
	}
	selected, commit, signed, err := r.currentVerified(ctx)
	if err != nil {
		return nil, err
	}
	nodes, value, err := r.readTreePath(ctx, commit.Data, []byte(path))
	if err != nil {
		return nil, err
	}
	if selected.Records != nil {
		indexed, found := selected.Records[path]
		if (value == nil) != !found || value != nil && !value.Equals(indexed) {
			return nil, ErrConflict
		}
	}
	blocks := make([]treeBlock, 0, len(nodes)+2)
	blocks = append(blocks, treeBlock{id: selected.Head.Commit, raw: signed})
	blocks = append(blocks, nodes...)
	if value != nil {
		raw, err := r.checkedBlock(ctx, *value)
		if err != nil {
			return nil, err
		}
		blocks = append(blocks, treeBlock{id: *value, raw: raw})
	}
	var out bytes.Buffer
	if err = car.WriteHeader(&car.CarHeader{Version: 1, Roots: []cid.Cid{selected.Head.Commit}}, &out); err != nil {
		return nil, err
	}
	seen := make(map[string]bool, len(blocks))
	for _, block := range blocks {
		if err = ctx.Err(); err != nil {
			return nil, err
		}
		if seen[block.id.KeyString()] {
			continue
		}
		seen[block.id.KeyString()] = true
		if err = carutil.LdWrite(&out, block.id.Bytes(), block.raw); err != nil {
			return nil, err
		}
	}
	return out.Bytes(), ctx.Err()
}

func (r *Repository) GetRecord(ctx context.Context, path string) (RecordView, error) {
	if _, _, err := syntax.ParseRepoPath(path); err != nil {
		return RecordView{}, ErrInvalid
	}
	selected, commit, _, err := r.currentVerified(ctx)
	if err != nil {
		return RecordView{}, err
	}
	_, value, err := r.readTreePath(ctx, commit.Data, []byte(path))
	if err != nil {
		return RecordView{}, err
	}
	if value == nil {
		return RecordView{}, ErrNotFound
	}
	if selected.Records != nil {
		indexed, found := selected.Records[path]
		if !found || !value.Equals(indexed) {
			return RecordView{}, ErrConflict
		}
	}
	return r.readRecordAt(ctx, path, *value)
}

func parseRecordCursor(raw string, did syntax.DID, query RecordQuery) (syntax.RecordKey, error) {
	if raw == "" {
		return "", nil
	}
	if len(raw) > 8192 {
		return "", ErrInvalid
	}
	decoded, err := base64.RawURLEncoding.DecodeString(raw)
	if err != nil {
		return "", ErrInvalid
	}
	var cursor recordCursor
	if json.Unmarshal(decoded, &cursor) != nil || cursor.Version != 1 || cursor.DID != did || cursor.Collection != query.Collection || cursor.Reverse != query.Reverse {
		return "", ErrInvalid
	}
	if _, err = syntax.ParseRecordKey(cursor.Key.String()); err != nil {
		return "", ErrInvalid
	}
	canonical, err := json.Marshal(cursor)
	if err != nil || !bytes.Equal(canonical, decoded) || base64.RawURLEncoding.EncodeToString(decoded) != raw {
		return "", ErrInvalid
	}
	return cursor.Key, nil
}

// ListRecords pages one verified current actor observation. Cursor scope is
// actor/collection/direction, not an immutable snapshot across requests.
func (r *Repository) ListRecords(ctx context.Context, query RecordQuery) (RecordPage, error) {
	if _, err := syntax.ParseNSID(query.Collection.String()); err != nil {
		return RecordPage{}, ErrInvalid
	}
	if query.Limit == 0 {
		query.Limit = 50
	}
	if query.Limit < 1 || query.Limit > 100 || r == nil {
		return RecordPage{}, ErrInvalid
	}
	start, err := parseRecordCursor(query.Cursor, r.did, query)
	if err != nil {
		return RecordPage{}, err
	}
	selected, err := r.currentSigned(ctx)
	if err != nil {
		return RecordPage{}, err
	}
	paths := make([]string, 0, len(selected.Records))
	for path := range selected.Records {
		collection, key, err := syntax.ParseRepoPath(path)
		if err != nil {
			return RecordPage{}, ErrInvalid
		}
		if collection != query.Collection {
			continue
		}
		if query.Cursor != "" && (!query.Reverse && key >= start || query.Reverse && key <= start) {
			continue
		}
		paths = append(paths, path)
	}
	sort.Slice(paths, func(i, j int) bool {
		if query.Reverse {
			return paths[i] < paths[j]
		}
		return paths[i] > paths[j]
	})
	if len(paths) > query.Limit {
		paths = paths[:query.Limit]
	}
	page := RecordPage{Head: selected.Head, Records: make([]RecordView, 0, len(paths))}
	for _, path := range paths {
		view, err := r.readSelected(ctx, selected, path)
		if err != nil {
			return RecordPage{}, err
		}
		page.Records = append(page.Records, view)
	}
	if len(paths) > 0 {
		_, key, _ := syntax.ParseRepoPath(paths[len(paths)-1])
		encoded, err := json.Marshal(recordCursor{Version: 1, DID: r.did, Collection: query.Collection, Reverse: query.Reverse, Key: key})
		if err != nil {
			return RecordPage{}, err
		}
		page.Cursor = base64.RawURLEncoding.EncodeToString(encoded)
	}
	return page, ctx.Err()
}

func (r *Repository) ListCollections(ctx context.Context) ([]syntax.NSID, error) {
	selected, err := r.currentSigned(ctx)
	if err != nil {
		return nil, err
	}
	collections := map[syntax.NSID]bool{}
	for path := range selected.Records {
		collection, _, err := syntax.ParseRepoPath(path)
		if err != nil {
			return nil, ErrInvalid
		}
		collections[collection] = true
	}
	out := make([]syntax.NSID, 0, len(collections))
	for collection := range collections {
		out = append(out, collection)
	}
	slices.Sort(out)
	return out, ctx.Err()
}
