package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
)

// BlobGeneration optionally reports an opaque registry revision. Inventory
// cursors use it to detect changes without enumerating every registration.
type BlobGeneration interface {
	BlobGeneration(context.Context, syntax.DID) (string, error)
}

// Owner-only missing inventory is a separate grant from public blob reads.
type BlobInventoryAuthorizer interface {
	AuthorizeBlobInventory(context.Context, Principal, syntax.DID, bool) error
}

type BlobItem struct {
	CID       cid.Cid
	RecordURI syntax.ATURI
}
type BlobPage struct {
	Items  []BlobItem
	Cursor string
}

type blobInventoryRow struct {
	CID       cid.Cid
	Path      string
	Ref       BlobRef
	Available bool
	sortKey   string
}
type blobCursor struct {
	Version    int        `json:"v"`
	DID        syntax.DID `json:"did"`
	Missing    bool       `json:"missing"`
	Head       string     `json:"head"`
	Generation string     `json:"generation"`
	After      string     `json:"after"`
}

// referenced derives expected blobs only from signed current record values.
// The registry alone cannot add uploaded, unassociated bytes to inventory.
func (s *Blobs) referenced(ctx context.Context, selected Snapshot) (map[string]blobInventoryRow, error) {
	index, err := s.repo.blobReferences(ctx, selected)
	if err != nil {
		return nil, err
	}
	found := make(map[string]blobInventoryRow, len(index))
	for key, entry := range index {
		found[key] = blobInventoryRow{CID: entry.Ref.CID, Path: entry.Path, Ref: entry.Ref, sortKey: entry.Ref.CID.String()}
	}
	return found, ctx.Err()
}

// List reports registered current associations for public callers, or missing
// current references only to a live owner. Cursor scope includes the observed
// head and registry generation; the two stores are not one transaction.
func (s *Blobs) List(ctx context.Context, p Principal, missing bool, limit int, cursor string) (BlobPage, error) {
	if err := ctx.Err(); err != nil {
		return BlobPage{}, err
	}
	if s == nil || s.policy == nil || s.repo == nil || s.registry == nil {
		return BlobPage{}, ErrInvalid
	}
	if limit == 0 {
		limit = 500
	}
	if limit < 1 || limit > 1000 || len(cursor) > 8192 {
		return BlobPage{}, ErrInvalid
	}
	if !missing {
		if err := s.policy.AuthorizeBlobRead(ctx, s.did); err != nil {
			return BlobPage{}, err
		}
	}
	if ownerPolicy, ok := s.policy.(BlobInventoryAuthorizer); ok {
		if err := ownerPolicy.AuthorizeBlobInventory(ctx, p, s.did, missing); err != nil {
			return BlobPage{}, err
		}
	} else if missing {
		return BlobPage{}, ErrDenied
	}
	if missing && (p.Subject != s.did || p.Proof == "") {
		return BlobPage{}, ErrDenied
	}
	selected, _, _, err := s.repo.currentVerified(ctx)
	if err != nil {
		return BlobPage{}, err
	}
	rows, err := s.repo.blobReferenceRows(ctx, selected)
	if err != nil {
		return BlobPage{}, err
	}
	lister, hasSnapshot := s.registry.(BlobLister)
	var registrySnapshot map[string]BlobRef
	var registryGeneration []byte
	if generation, ok := s.registry.(BlobGeneration); ok {
		value, generationErr := generation.BlobGeneration(ctx, s.did)
		if generationErr != nil {
			return BlobPage{}, generationErr
		}
		registryGeneration = []byte(value)
	}
	if hasSnapshot {
		refs, listErr := lister.List(ctx, s.did)
		if listErr != nil {
			return BlobPage{}, listErr
		}
		registrySnapshot = make(map[string]BlobRef, len(refs))
		for _, ref := range refs {
			registrySnapshot[ref.CID.KeyString()] = ref
		}
		if len(registryGeneration) == 0 {
			registryGeneration, err = json.Marshal(refs)
			if err != nil {
				return BlobPage{}, err
			}
		}
	} else if len(registryGeneration) == 0 {
		if usage, ok := s.registry.(BlobUsage); ok {
			count, bytes, usageErr := usage.Usage(ctx, s.did)
			if usageErr != nil {
				return BlobPage{}, usageErr
			}
			registryGeneration, err = json.Marshal(struct {
				Count int64
				Bytes int64
			}{count, bytes})
			if err != nil {
				return BlobPage{}, err
			}
		}
	}
	generationData := make([]byte, 0, len(selected.Head.Commit.String())+1+len(registryGeneration))
	generationData = append(generationData, selected.Head.Commit.String()...)
	generationData = append(generationData, 0)
	generationData = append(generationData, registryGeneration...)
	digest := sha256.Sum256(generationData)
	generation := hex.EncodeToString(digest[:])
	start := 0
	if cursor != "" {
		decoded, err := base64.RawURLEncoding.DecodeString(cursor)
		if err != nil {
			return BlobPage{}, ErrInvalid
		}
		var selectedCursor blobCursor
		if json.Unmarshal(decoded, &selectedCursor) != nil || selectedCursor.Version != 1 || selectedCursor.DID != s.did || selectedCursor.Missing != missing {
			return BlobPage{}, ErrInvalid
		}
		canonical, err := json.Marshal(selectedCursor)
		if err != nil || !bytes.Equal(decoded, canonical) || base64.RawURLEncoding.EncodeToString(decoded) != cursor {
			return BlobPage{}, ErrInvalid
		}
		if selectedCursor.Head != selected.Head.Commit.String() || selectedCursor.Generation != generation {
			return BlobPage{}, ErrConflict
		}
		start = sort.Search(len(rows), func(i int) bool { return rows[i].sortKey > selectedCursor.After })
		if start == 0 || start > len(rows) || rows[start-1].sortKey != selectedCursor.After {
			return BlobPage{}, ErrInvalid
		}
	}
	page := BlobPage{Items: make([]BlobItem, 0, limit)}
	for index, row := range rows[start:] {
		if err = ctx.Err(); err != nil {
			return BlobPage{}, err
		}
		var actual BlobRef
		var found bool
		if registrySnapshot != nil {
			actual, found = registrySnapshot[row.CID.KeyString()]
		} else {
			actual, err = s.registry.Lookup(ctx, s.did, row.CID)
			if err == nil {
				found = true
			} else if !errors.Is(err, ErrNotFound) {
				return BlobPage{}, err
			}
		}
		if found {
			if actual != row.Ref {
				return BlobPage{}, ErrInvalid
			}
			if missing {
				continue
			}
		} else if !missing {
			continue
		}
		uri, err := syntax.ParseATURI("at://" + s.did.String() + "/" + row.Path)
		if err != nil {
			return BlobPage{}, ErrInvalid
		}
		page.Items = append(page.Items, BlobItem{CID: row.CID, RecordURI: uri})
		if len(page.Items) == limit {
			if start+index+1 < len(rows) {
				encoded, err := json.Marshal(blobCursor{Version: 1, DID: s.did, Missing: missing, Head: selected.Head.Commit.String(), Generation: generation, After: page.Items[len(page.Items)-1].CID.String()})
				if err != nil {
					return BlobPage{}, err
				}
				page.Cursor = base64.RawURLEncoding.EncodeToString(encoded)
			}
			break
		}
	}
	return page, ctx.Err()
}

func (s *Blobs) ExpectedCount(ctx context.Context, p Principal) (int64, error) {
	if s == nil || s.policy == nil || s.repo == nil {
		return 0, ErrInvalid
	}
	owner, ok := s.policy.(BlobInventoryAuthorizer)
	if !ok || p.Subject != s.did || p.Proof == "" {
		return 0, ErrDenied
	}
	if err := owner.AuthorizeBlobInventory(ctx, p, s.did, true); err != nil {
		return 0, err
	}
	selected, err := s.repo.currentSigned(ctx)
	if err != nil {
		return 0, err
	}
	refs, err := s.referenced(ctx, selected)
	if err != nil {
		return 0, err
	}
	if err = owner.AuthorizeBlobInventory(ctx, p, s.did, true); err != nil {
		return 0, err
	}
	return int64(len(refs)), ctx.Err()
}
