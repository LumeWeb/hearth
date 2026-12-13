package core

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"

	"github.com/bluesky-social/indigo/atproto/syntax"
	blocks "github.com/ipfs/go-block-format"
	"github.com/ipfs/go-cid"
)

type WriteAction string

const (
	CreateRecord WriteAction = "create"
	UpdateRecord WriteAction = "update"
	DeleteRecord WriteAction = "delete"
)

type ValidationMode uint8

const (
	ValidationDefault ValidationMode = iota
	ValidationRequired
	ValidationDisabled
)

type Write struct {
	Action WriteAction
	Path   string
	Record []byte
	// A pointer to cid.Undef requires absence, while nil leaves the record unguarded.
	SwapRecord *cid.Cid
	Validation ValidationMode `json:"validation,omitempty"`
}

type Mutation struct {
	ID         string
	Rev        syntax.TID
	SwapCommit cid.Cid
	Writes     []Write
}

type WriteResult struct {
	Action           WriteAction
	Path             string
	CID              cid.Cid
	ValidationStatus string
}

type MutationResult struct {
	// Snapshot carries the accepted head. When the authority implements
	// DeltaAuthority, Records is the net change and Delta is true; otherwise
	// Apply preserves the original full-record snapshot contract.
	Snapshot Snapshot
	Results  []WriteResult
}

// SchemaValidator is supplied by the embedding. An unknown collection returns
// ErrSchemaUnknown; policy chooses whether that result is acceptable.
type SchemaValidator interface {
	ValidateRecord(context.Context, syntax.NSID, syntax.RecordKey, map[string]any) error
}

func NewValidatedRepository(did syntax.DID, blocks Blocks, actor Authority, signer Signer, schema SchemaValidator) (*Repository, error) {
	if schema == nil {
		return nil, ErrInvalid
	}
	r, err := NewRepository(did, blocks, actor, signer)
	if err != nil {
		return nil, err
	}
	r.schema = schema
	return r, nil
}

// Apply validates each ordered write against the preceding write's index,
// stages only net-reachable bytes, and asks the actor authority to accept one
// head, one net intent and one original-snapshot receipt in a single CAS.
func (r *Repository) Apply(ctx context.Context, input Mutation) (MutationResult, error) {
	if err := ctx.Err(); err != nil {
		return MutationResult{}, err
	}
	if r == nil {
		return MutationResult{}, ErrInvalid
	}
	r.blockMu.Lock()
	defer r.blockMu.Unlock()
	if len(input.Writes) > 200 || ValidateToken(RequestToken{ID: input.ID}) != nil {
		return MutationResult{}, ErrInvalid
	}
	if _, err := syntax.ParseTID(input.Rev.String()); err != nil {
		return MutationResult{}, ErrInvalid
	}
	request, err := json.Marshal(struct {
		DID   syntax.DID
		Input Mutation
	}{r.did, input})
	if err != nil {
		return MutationResult{}, ErrInvalid
	}
	token := RequestToken{ID: input.ID, Hash: sha256.Sum256(request)}
	prior, err := r.authority.Accepted(ctx, token.ID)
	if err == nil {
		if prior.Token != token || prior.Snapshot.DID != r.did {
			return MutationResult{}, ErrConflict
		}
		if prior.Snapshot.DID != r.did || !validHeadShape(prior.Snapshot) {
			return MutationResult{}, ErrConflict
		}
		items, err := r.replayResults(ctx, input.Writes)
		if err != nil {
			return MutationResult{}, err
		}
		return MutationResult{Snapshot: prior.Snapshot.clone(), Results: items}, nil
	}
	if !errors.Is(err, ErrNotFound) {
		return MutationResult{}, err
	}
	current, err := r.currentHead(ctx)
	if err != nil {
		return MutationResult{}, err
	}
	if current.DID != r.did {
		return MutationResult{}, ErrConflict
	}
	if input.Rev <= current.Head.Rev {
		return MutationResult{}, ErrConflict
	}
	if input.SwapCommit.Defined() && !input.SwapCommit.Equals(current.Head.Commit) {
		return MutationResult{}, ErrConflict
	}
	// current came from the trusted authority as an already accepted snapshot.
	// Full path validation belongs at ingestion/Prime; re-walking every record
	// on each write makes one-record Apply scale with repository size.
	if !validHeadShape(current) {
		return MutationResult{}, ErrConflict
	}
	if _, _, err = r.verifiedCommit(ctx, current); err != nil {
		return MutationResult{}, err
	}
	tree, err := r.treeFor(ctx, current)
	if err != nil {
		return MutationResult{}, err
	}
	accepted := false
	defer func() {
		if !accepted {
			// The cached tree may have been mutated by a rejected attempt.
			r.tree = nil
			r.treeHead = cid.Undef
		}
	}()
	pathOldNodes := map[string][]string{}
	changedPaths := map[string]bool{}
	touchedPaths := map[string]bool{}
	beforeRecords := map[string]cid.Cid{}
	hasDelete := false
	for _, write := range input.Writes {
		if write.Action == DeleteRecord {
			hasDelete = true
		}
		touchedPaths[write.Path] = true
		if _, seen := beforeRecords[write.Path]; !seen {
			old, getErr := tree.Get([]byte(write.Path))
			if getErr != nil {
				return MutationResult{}, getErr
			}
			if old != nil {
				beforeRecords[write.Path] = *old
			}
		}
		nodes, _, walkErr := r.readTreePathFrom(ctx, current.Head.Data, []byte(write.Path), r.checkedBlock)
		if walkErr != nil {
			return MutationResult{}, walkErr
		}
		for _, node := range nodes {
			pathOldNodes[write.Path] = append(pathOldNodes[write.Path], node.id.KeyString())
		}
	}
	next := Snapshot{DID: current.DID, Head: current.Head, Records: make(map[string]cid.Cid), Delta: true}
	finalRecords := make(map[string]cid.Cid)
	results := make([]WriteResult, 0, len(input.Writes))
	staged := make(map[string][]byte)
	blobUpserts := make(map[string][]BlobRef)
	blobDeletes := make(map[string]bool)
	for _, write := range input.Writes {
		collection, key, err := syntax.ParseRepoPath(write.Path)
		if err != nil {
			return MutationResult{}, ErrInvalid
		}
		oldPtr, getErr := tree.Get([]byte(write.Path))
		if getErr != nil {
			return MutationResult{}, getErr
		}
		old := cid.Undef
		if oldPtr != nil {
			old = *oldPtr
		}
		present := old.Defined()
		if write.SwapRecord != nil && !write.SwapRecord.Equals(old) {
			return MutationResult{}, ErrConflict
		}
		item := WriteResult{Action: write.Action, Path: write.Path}
		switch write.Action {
		case CreateRecord, UpdateRecord:
			if (write.Action == CreateRecord && present) || (write.Action == UpdateRecord && !present) {
				return MutationResult{}, ErrConflict
			}
			if write.Validation > ValidationDisabled {
				return MutationResult{}, ErrInvalid
			}
			obj, encoded, err := canonicalRecord(write.Record, collection)
			if err != nil {
				return MutationResult{}, err
			}
			if r.schema != nil && write.Validation != ValidationDisabled {
				if err = r.schema.ValidateRecord(ctx, collection, key, obj); err != nil {
					if !errors.Is(err, ErrSchemaUnknown) || write.Validation == ValidationRequired {
						return MutationResult{}, err
					}
					item.ValidationStatus = "unknown"
				} else {
					item.ValidationStatus = "valid"
				}
			}
			if err = r.validateBlobRecord(ctx, obj); err != nil {
				return MutationResult{}, err
			}
			refs, err := extractBlobRefs(obj)
			if err != nil {
				return MutationResult{}, err
			}
			blobUpserts[write.Path] = refs
			item.CID, err = blockCID(encoded)
			if err != nil {
				return MutationResult{}, err
			}
			finalRecords[write.Path] = item.CID
			next.Records[write.Path] = item.CID
			prior, insertErr := tree.Insert([]byte(write.Path), item.CID)
			if insertErr != nil {
				return MutationResult{}, insertErr
			}
			if prior == nil || !prior.Equals(item.CID) {
				changedPaths[write.Path] = true
			}
			staged[item.CID.String()] = encoded
		case DeleteRecord:
			if !present || len(write.Record) != 0 {
				return MutationResult{}, ErrConflict
			}
			delete(finalRecords, write.Path)
			delete(next.Records, write.Path)
			removed, removeErr := tree.Remove([]byte(write.Path))
			if removeErr != nil {
				return MutationResult{}, removeErr
			}
			if removed != nil {
				changedPaths[write.Path] = true
			}
			blobDeletes[write.Path] = true
		default:
			return MutationResult{}, ErrInvalid
		}
		results = append(results, item)
	}
	// A no-op write (same CID) must not appear as an unreported delta change.
	for path := range touchedPaths {
		old, hadOld := beforeRecords[path]
		nextID, hasNext := finalRecords[path]
		if hadOld == hasNext && (!hadOld || old.Equals(nextID)) {
			delete(next.Records, path)
		}
	}
	for path := range blobUpserts {
		if _, present := finalRecords[path]; !present {
			delete(blobUpserts, path)
			blobDeletes[path] = true
		}
	}
	oldPathNodes := map[string]bool{}
	for path := range changedPaths {
		for _, id := range pathOldNodes[path] {
			oldPathNodes[id] = true
		}
	}
	changes := writeChanges(beforeRecords, finalRecords, touchedPaths)
	selectionOld := make(map[string]cid.Cid)
	selectionNew := make(map[string]cid.Cid)
	for _, change := range changes {
		if change.Before.Defined() {
			selectionOld[change.Path] = change.Before
		}
		if change.After.Defined() {
			selectionNew[change.Path] = change.After
		}
	}
	count, err := r.recordCount(ctx, current)
	if err != nil {
		return MutationResult{}, err
	}
	creates, deletes := 0, 0
	for _, change := range changes {
		if change.After.Defined() {
			creates++
		}
		if change.Before.Defined() {
			deletes++
		}
	}
	if count+creates-deletes > r.maxRecords() {
		return MutationResult{}, ErrInvalid
	}
	root, nodes, err := writeTreeBlocks(ctx, tree)
	if err != nil {
		return MutationResult{}, err
	}
	var exactNodes map[cid.Cid]bool
	if hasDelete {
		exactNodes = treeNodeIDs(tree, nodes)
	}
	if root.Equals(current.Head.Data) {
		// A net no-op batch (for example create then delete) may leave the
		// tree clean; the old selected nodes are still the current nodes.
		oldPathNodes = nil
	}
	head, signed, err := r.sign(ctx, root, input.Rev)
	if err != nil {
		return MutationResult{}, err
	}
	tracker := &staging{repo: r}
	committed := false
	defer func() {
		if !committed {
			tracker.cleanup(context.WithoutCancel(ctx))
		}
	}()
	for _, key := range slices.Sorted(maps.Keys(nodes)) {
		id, err := cid.Decode(key)
		if err != nil {
			return MutationResult{}, err
		}
		if err = tracker.put(ctx, id, nodes[key]); err != nil {
			return MutationResult{}, fmt.Errorf("stage repository node: %w", err)
		}
	}
	// Intermediate values replaced or deleted within this batch never enter
	// the final index, so they require neither storage nor public visibility.
	seen := map[string]bool{}
	for _, id := range next.Records {
		key := id.String()
		if seen[key] {
			continue
		}
		seen[key] = true
		if raw, ok := staged[key]; ok {
			if err = tracker.put(ctx, id, raw); err != nil {
				return MutationResult{}, fmt.Errorf("stage record: %w", err)
			}
		}
	}
	if err = tracker.put(ctx, head.Commit, signed); err != nil {
		return MutationResult{}, fmt.Errorf("stage signed commit: %w", err)
	}
	next.Head = head
	intent, err := r.prepareEventFrom(ctx, next, Intent{Commit: head.Commit, Previous: current.Head.Commit, Since: current.Head.Rev, PrevData: current.Head.Data, Operations: changes}, tracker)
	if err != nil {
		return MutationResult{}, err
	}
	if err = ctx.Err(); err != nil {
		return MutationResult{}, err
	}
	var acceptSnapshot Snapshot
	deltaAccepted := false
	var accept func() error
	if deltaAuthority, ok := r.authority.(DeltaAuthority); ok {
		deltaAccepted = true
		accept = func() error { return deltaAuthority.AcceptDelta(ctx, current.Head.Commit, next, intent, token) }
	} else {
		// Preserve the original full-snapshot contract for authorities that do
		// not opt into delta acceptance. This fallback is intentionally O(n).
		full, fullErr := r.authority.Current(ctx)
		if fullErr != nil {
			return MutationResult{}, fullErr
		}
		if full.Records == nil {
			full.Records = make(map[string]cid.Cid)
			if fullErr = tree.WriteToMap(full.Records); fullErr != nil {
				return MutationResult{}, fullErr
			}
		} else {
			for _, change := range changes {
				if change.After.Defined() {
					full.Records[change.Path] = change.After
				} else {
					delete(full.Records, change.Path)
				}
			}
		}
		full.Head = next.Head
		full.Delta = false
		acceptSnapshot = full
		accept = func() error { return r.authority.Accept(ctx, current.Head.Commit, acceptSnapshot, intent, token) }
	}
	if err = accept(); err != nil {
		_, lookupErr := r.authority.Accepted(context.WithoutCancel(ctx), token.ID)
		if lookupErr == nil {
			committed = true
			accepted = true
			if flushErr := tracker.flush(context.WithoutCancel(ctx)); flushErr == nil {
				r.tree = tree
				r.treeHead = next.Head.Commit
				r.applyBlobChanges(context.WithoutCancel(ctx), current.Head.Commit, current.Head.Rev.Integer(), next.Head.Commit, next.Head.Rev.Integer(), blobUpserts, blobDeletes)
				if hasDelete {
					r.setSelectionCIDs(next, tree, exactNodes)
				} else {
					r.updateSelectionIndex(ctx, current, next, selectionOld, oldPathNodes, nodes, selectionNew)
				}
			}
		} else if !errors.Is(lookupErr, ErrNotFound) {
			// The authority may have committed before the reply or recovery
			// lookup failed. Retain staged bytes; deleting them can corrupt an
			// accepted head. The accepted head is unknown, so force the next
			// read to rebuild its caches.
			committed = true
			r.tree = nil
			r.treeHead = cid.Undef
			r.invalidateSelection()
			if flushErr := tracker.flush(context.WithoutCancel(ctx)); flushErr != nil {
				return MutationResult{}, errors.Join(err, flushErr)
			}
		}
		return MutationResult{}, err
	}
	committed = true
	accepted = true
	if err = tracker.flush(context.WithoutCancel(ctx)); err != nil {
		r.tree = nil
		r.treeHead = cid.Undef
		return MutationResult{}, err
	}
	r.tree = tree
	r.treeHead = next.Head.Commit
	r.applyBlobChanges(context.WithoutCancel(ctx), current.Head.Commit, current.Head.Rev.Integer(), next.Head.Commit, next.Head.Rev.Integer(), blobUpserts, blobDeletes)
	if hasDelete {
		r.setSelectionCIDs(next, tree, exactNodes)
	} else {
		r.updateSelectionIndex(ctx, current, next, selectionOld, oldPathNodes, nodes, selectionNew)
	}
	if !deltaAccepted {
		return MutationResult{Snapshot: acceptSnapshot.clone(), Results: results}, nil
	}
	return MutationResult{Snapshot: next.clone(), Results: results}, nil
}

// Create is the trusted single-write convenience form of Apply. Public request
// handlers must still use a policy-gated RecordService with a schema catalog.
func (r *Repository) Create(ctx context.Context, collection syntax.NSID, key syntax.RecordKey, record []byte, rev syntax.TID) (Snapshot, error) {
	path := collection.String() + "/" + key.String()
	out, err := r.Apply(ctx, Mutation{ID: "create:" + rev.String() + ":" + path, Rev: rev, Writes: []Write{{Action: CreateRecord, Path: path, Record: record}}})
	return out.Snapshot, err
}

func (r *Repository) replayResults(ctx context.Context, writes []Write) ([]WriteResult, error) {
	items := make([]WriteResult, 0, len(writes))
	for _, write := range writes {
		item := WriteResult{Action: write.Action, Path: write.Path}
		if write.Action != DeleteRecord {
			collection, key, err := syntax.ParseRepoPath(write.Path)
			if err != nil {
				return nil, ErrInvalid
			}
			obj, encoded, err := canonicalRecord(write.Record, collection)
			if err != nil {
				return nil, err
			}
			item.CID, err = blockCID(encoded)
			if err != nil {
				return nil, err
			}
			if r.schema != nil && write.Validation != ValidationDisabled {
				validation := r.schema.ValidateRecord(ctx, collection, key, obj)
				if validation == nil {
					item.ValidationStatus = "valid"
				} else if errors.Is(validation, ErrSchemaUnknown) && write.Validation == ValidationDefault {
					item.ValidationStatus = "unknown"
				}
			}
		}
		items = append(items, item)
	}
	return items, nil
}

type repositoryBlockSource struct{ repo *Repository }

func (s repositoryBlockSource) Get(ctx context.Context, id cid.Cid) (blocks.Block, error) {
	raw, err := s.repo.checkedBlock(ctx, id)
	if err != nil {
		return nil, err
	}
	return blocks.NewBlockWithCid(raw, id)
}

// recordCount uses the optional constant-time authority summary. A fallback
// authority without one still gets correct limit enforcement.
func (r *Repository) recordCount(ctx context.Context, current Snapshot) (int, error) {
	if counter, ok := r.authority.(RecordCounter); ok {
		return counter.RecordCount(ctx)
	}
	if current.Records != nil {
		return len(current.Records), nil
	}
	full, err := r.authority.Current(ctx)
	if err != nil {
		return 0, err
	}
	return len(full.Records), nil
}
