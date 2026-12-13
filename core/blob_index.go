package core

import (
	"context"
	"sort"

	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/ipfs/go-cid"
)

type blobAssociation struct {
	Ref  BlobRef
	Path string
}

// blobIndex is maintained incrementally from accepted writes. byRef keeps
// removal proportional to the paths that reference one blob.
type blobIndex struct {
	byCID  map[string]blobAssociation
	byPath map[string]map[string]BlobRef
	byRef  map[string]map[string]BlobRef
}

func newBlobIndex() *blobIndex {
	return &blobIndex{
		byCID:  make(map[string]blobAssociation),
		byPath: make(map[string]map[string]BlobRef),
		byRef:  make(map[string]map[string]BlobRef),
	}
}

func (i *blobIndex) lookup(id cid.Cid) (BlobRef, bool) {
	if i == nil {
		return BlobRef{}, false
	}
	entry, ok := i.byCID[id.KeyString()]
	return entry.Ref, ok
}

func (i *blobIndex) add(path string, refs []BlobRef) error {
	if i.byPath == nil {
		i.byPath = make(map[string]map[string]BlobRef)
	}
	if i.byCID == nil {
		i.byCID = make(map[string]blobAssociation)
	}
	if i.byRef == nil {
		i.byRef = make(map[string]map[string]BlobRef)
	}
	entries := make(map[string]BlobRef, len(refs))
	for _, ref := range refs {
		key := ref.CID.KeyString()
		if prior, found := entries[key]; found && prior != ref {
			return ErrInvalid
		}
		entries[key] = ref
		prior, found := i.byCID[key]
		if !found || path < prior.Path {
			continue
		}
		if prior.Path == path {
			if prior.Ref != ref {
				return ErrInvalid
			}
			continue
		}
		if prior.Ref != ref {
			return ErrInvalid
		}
	}
	if _, found := i.byPath[path]; found {
		i.remove(path)
	}
	for key, ref := range entries {
		prior, found := i.byCID[key]
		if !found || path < prior.Path {
			i.byCID[key] = blobAssociation{Ref: ref, Path: path}
		}
		paths := i.byRef[key]
		if paths == nil {
			paths = make(map[string]BlobRef)
			i.byRef[key] = paths
		}
		paths[path] = ref
	}
	i.byPath[path] = entries
	return nil
}

func (i *blobIndex) remove(path string) {
	entries, found := i.byPath[path]
	if !found {
		return
	}
	delete(i.byPath, path)
	for key := range entries {
		paths := i.byRef[key]
		if paths == nil {
			delete(i.byCID, key)
			continue
		}
		delete(paths, path)
		if len(paths) == 0 {
			delete(i.byRef, key)
			delete(i.byCID, key)
			continue
		}
		replacement := ""
		var ref BlobRef
		for other, candidate := range paths {
			if replacement == "" || other < replacement {
				replacement, ref = other, candidate
			}
		}
		i.byCID[key] = blobAssociation{Ref: ref, Path: replacement}
	}
}

func (r *Repository) buildBlobIndex(ctx context.Context, selected Snapshot) (*blobIndex, error) {
	image, err := r.loadTreeImage(ctx, selected.Head.Data, selected.Records, false)
	if err != nil {
		return nil, err
	}
	index := newBlobIndex()
	for path, id := range image.records {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		view, err := r.readRecordAt(ctx, path, id)
		if err != nil {
			return nil, err
		}
		record, err := atdata.UnmarshalJSON(view.JSON)
		if err != nil {
			return nil, ErrInvalid
		}
		refs, err := extractBlobRefs(record)
		if err != nil {
			return nil, err
		}
		if err = index.add(path, refs); err != nil {
			return nil, err
		}
	}
	return index, ctx.Err()
}

// blobLookupCached answers from the current head cache without materialising
// the record map. The third result distinguishes a cache hit from a miss.
func (r *Repository) blobLookupCached(head Head, id cid.Cid) (BlobRef, bool, bool) {
	r.blobMu.Lock()
	defer r.blobMu.Unlock()
	if r.blobIndex == nil || !r.blobHead.Equals(head.Commit) {
		return BlobRef{}, false, false
	}
	ref, found := r.blobIndex.lookup(id)
	return ref, found, true
}

// blobLookup reads one association without exposing the mutable index to a
// concurrent Apply. Collection calls currentBlobs under blockMu; public lookups
// use this lock-protected form.
func (r *Repository) blobLookup(ctx context.Context, selected Snapshot, id cid.Cid) (BlobRef, bool, error) {
	r.blobMu.Lock()
	if r.blobHead.Equals(selected.Head.Commit) && r.blobIndex != nil {
		ref, found := r.blobIndex.lookup(id)
		r.blobMu.Unlock()
		return ref, found, nil
	}
	r.blobMu.Unlock()
	index, err := r.buildBlobIndex(ctx, selected)
	if err != nil {
		return BlobRef{}, false, err
	}
	r.blobMu.Lock()
	if r.blobHead.Equals(selected.Head.Commit) && r.blobIndex != nil {
		ref, found := r.blobIndex.lookup(id)
		r.blobMu.Unlock()
		return ref, found, nil
	}
	if r.blobIndex == nil || selected.Head.Rev.Integer() > r.blobRev {
		r.blobHead = selected.Head.Commit
		r.blobRev = selected.Head.Rev.Integer()
		r.blobIndex = index
		r.blobRows = nil
	}
	ref, found := index.lookup(id)
	r.blobMu.Unlock()
	return ref, found, nil
}

// blobReferences copies the by-CID association map under blobMu. The returned
// map is independent of later writes and safe for inventory pagination.
func (r *Repository) blobReferences(ctx context.Context, selected Snapshot) (map[string]blobAssociation, error) {
	r.blobMu.Lock()
	if r.blobHead.Equals(selected.Head.Commit) && r.blobIndex != nil {
		out := make(map[string]blobAssociation, len(r.blobIndex.byCID))
		for key, entry := range r.blobIndex.byCID {
			out[key] = entry
		}
		r.blobMu.Unlock()
		return out, nil
	}
	r.blobMu.Unlock()
	index, err := r.buildBlobIndex(ctx, selected)
	if err != nil {
		return nil, err
	}
	r.blobMu.Lock()
	if r.blobHead.Equals(selected.Head.Commit) && r.blobIndex != nil {
		out := make(map[string]blobAssociation, len(r.blobIndex.byCID))
		for key, entry := range r.blobIndex.byCID {
			out[key] = entry
		}
		r.blobMu.Unlock()
		return out, nil
	}
	if r.blobIndex == nil || selected.Head.Rev.Integer() > r.blobRev {
		r.blobHead = selected.Head.Commit
		r.blobRev = selected.Head.Rev.Integer()
		r.blobIndex = index
		r.blobRows = nil
	}
	out := make(map[string]blobAssociation, len(index.byCID))
	for key, entry := range index.byCID {
		out[key] = entry
	}
	r.blobMu.Unlock()
	return out, nil
}

// currentBlobs returns the maintained association index. A head changed by
// this process was already indexed by Apply or Import; a head first observed
// from an external authority costs one rebuild.
func (r *Repository) currentBlobs(ctx context.Context, selected Snapshot) (*blobIndex, error) {
	r.blobMu.Lock()
	if r.blobHead.Equals(selected.Head.Commit) && r.blobIndex != nil {
		index := r.blobIndex
		r.blobMu.Unlock()
		return index, nil
	}
	r.blobMu.Unlock()
	index, err := r.buildBlobIndex(ctx, selected)
	if err != nil {
		return nil, err
	}
	r.blobMu.Lock()
	if r.blobIndex == nil || selected.Head.Rev.Integer() > r.blobRev {
		r.blobHead = selected.Head.Commit
		r.blobRev = selected.Head.Rev.Integer()
		r.blobIndex = index
		r.blobRows = nil
	}
	r.blobMu.Unlock()
	return index, ctx.Err()
}

func (r *Repository) storeBlobIndex(head cid.Cid, rev uint64, index *blobIndex) {
	r.blobMu.Lock()
	r.blobHead = head
	r.blobRev = rev
	r.blobIndex = index
	r.blobRows = nil
	r.blobMu.Unlock()
}

func (r *Repository) resetBlobIndex(head cid.Cid, rev uint64) {
	r.blobMu.Lock()
	r.blobHead = head
	r.blobRev = rev
	r.blobIndex = newBlobIndex()
	r.blobRows = nil
	r.blobMu.Unlock()
}

// applyBlobChanges updates the index after a successful acceptance. If the
// prior head is not cached, it rebuilds once from the accepted snapshot.
func (r *Repository) applyBlobChanges(ctx context.Context, from cid.Cid, fromRev uint64, to cid.Cid, toRev uint64, upserts map[string][]BlobRef, deletes map[string]bool) {
	r.blobMu.Lock()
	if r.blobHead.Equals(from) && r.blobRev == fromRev && r.blobIndex != nil {
		index := r.blobIndex
		for path := range deletes {
			index.remove(path)
		}
		for path, refs := range upserts {
			index.remove(path)
			if err := index.add(path, refs); err != nil {
				r.blobIndex = nil
				break
			}
		}
		r.blobHead = to
		r.blobRev = toRev
		r.blobRows = nil
		r.blobMu.Unlock()
		return
	}
	r.blobMu.Unlock()
	current, err := r.currentSigned(ctx)
	if err != nil || !current.Head.Commit.Equals(to) {
		return
	}
	index, err := r.buildBlobIndex(ctx, current)
	if err != nil {
		return
	}
	r.blobMu.Lock()
	r.blobHead = to
	r.blobRev = toRev
	r.blobIndex = index
	r.blobRows = nil
	r.blobMu.Unlock()
}

// blobReferenceRows returns the current associations in printable-CID order.
// The slice is cached per head, so a warm page request only scans the rows it
// needs. Registry availability remains a separate concern.
func (r *Repository) blobReferenceRows(ctx context.Context, selected Snapshot) ([]blobInventoryRow, error) {
	r.blobMu.Lock()
	if r.blobHead.Equals(selected.Head.Commit) && r.blobIndex != nil && r.blobRows != nil {
		rows := r.blobRows
		r.blobMu.Unlock()
		return rows, nil
	}
	r.blobMu.Unlock()
	index, err := r.currentBlobs(ctx, selected)
	if err != nil {
		if selected.Records != nil {
			return nil, err
		}
		full, fullErr := r.currentSigned(ctx)
		if fullErr != nil {
			return nil, fullErr
		}
		selected = full
		index, err = r.currentBlobs(ctx, selected)
		if err != nil {
			return nil, err
		}
	}
	r.blobMu.Lock()
	rows := make([]blobInventoryRow, 0, len(index.byCID))
	for _, entry := range index.byCID {
		rows = append(rows, blobInventoryRow{CID: entry.Ref.CID, Path: entry.Path, Ref: entry.Ref, sortKey: entry.Ref.CID.String()})
	}
	sort.Slice(rows, func(i, j int) bool { return rows[i].sortKey < rows[j].sortKey })
	if r.blobHead.Equals(selected.Head.Commit) && r.blobIndex == index {
		r.blobRows = rows
	}
	r.blobMu.Unlock()
	return rows, nil
}
