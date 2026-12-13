package core

import (
	"context"

	"github.com/bluesky-social/indigo/atproto/repo/mst"
	"github.com/ipfs/go-cid"
)

// selectionIndex is the current selected block set. Building it walks the MST
// once per accepted head; repeat getBlocks calls are then O(requested).
// It is derived from a signed root and is never exposed directly.
type selectionIndex struct {
	commit  cid.Cid
	records map[string]int
	nodes   map[string]bool
}

func (r *Repository) setSelectionIndex(selected Snapshot, nodes map[string][]byte) {
	index := &selectionIndex{
		commit:  selected.Head.Commit,
		records: make(map[string]int, len(selected.Records)),
		nodes:   make(map[string]bool, len(nodes)),
	}
	for _, id := range selected.Records {
		index.records[id.KeyString()]++
	}
	for key := range nodes {
		id, err := cid.Decode(key)
		if err != nil {
			continue
		}
		index.nodes[id.KeyString()] = true
	}
	r.cacheMu.Lock()
	r.cacheHead = selected.Head.Commit
	r.cacheRev = selected.Head.Rev.Integer()
	r.cacheIndex = index
	r.cacheStaleHead = cid.Undef
	r.cacheStaleIndex = nil
	r.cacheMu.Unlock()
}

// treeRecordIDs counts value CIDs in the in-memory MST. Delete merges can
// change paths without a clean delta, so the selection cache rebuilds only in
// that rarer case. Counts preserve records that share one value CID.
func treeRecordIDs(tree *mst.Tree) map[string]int {
	ids := map[string]int{}
	if tree == nil {
		return ids
	}
	seen := map[*mst.Node]bool{}
	var walk func(*mst.Node)
	walk = func(n *mst.Node) {
		if n == nil || seen[n] {
			return
		}
		seen[n] = true
		for _, entry := range n.Entries {
			if entry.Value != nil && entry.Value.Defined() {
				ids[entry.Value.KeyString()]++
			}
			if entry.Child != nil {
				walk(entry.Child)
			}
		}
	}
	walk(tree.Root)
	return ids
}

// treeNodeIDs returns every clean node CID reachable from the in-memory tree
// plus the newly written dirty nodes. Delete merges can dissolve sibling nodes
// that were never on the removed path, so a delta-only removal is not exact.
func treeNodeIDs(tree *mst.Tree, staged map[string][]byte) map[cid.Cid]bool {
	ids := make(map[cid.Cid]bool, len(staged))
	for key := range staged {
		if id, err := cid.Decode(key); err == nil {
			ids[id] = true
		}
	}
	seen := map[*mst.Node]bool{}
	var walk func(*mst.Node)
	walk = func(n *mst.Node) {
		if n == nil || seen[n] {
			return
		}
		seen[n] = true
		if n.CID != nil && n.CID.Defined() {
			ids[*n.CID] = true
		}
		for _, entry := range n.Entries {
			if entry.Child != nil {
				walk(entry.Child)
				continue
			}
			if entry.ChildCID != nil && entry.ChildCID.Defined() {
				ids[*entry.ChildCID] = true
			}
		}
	}
	if tree != nil {
		walk(tree.Root)
	}
	return ids
}

func (r *Repository) setSelectionCIDs(selected Snapshot, tree *mst.Tree, nodes map[cid.Cid]bool) {
	index := &selectionIndex{
		commit:  selected.Head.Commit,
		records: make(map[string]int),
		nodes:   make(map[string]bool, len(nodes)),
	}
	if tree != nil {
		for key, count := range treeRecordIDs(tree) {
			index.records[key] += count
		}
	} else {
		for _, id := range selected.Records {
			index.records[id.KeyString()]++
		}
	}
	for id := range nodes {
		index.nodes[id.KeyString()] = true
	}
	r.cacheMu.Lock()
	r.cacheHead = selected.Head.Commit
	r.cacheRev = selected.Head.Rev.Integer()
	r.cacheIndex = index
	r.cacheStaleHead = cid.Undef
	r.cacheStaleIndex = nil
	r.cacheMu.Unlock()
}

func (r *Repository) updateSelectionIndex(ctx context.Context, current, selected Snapshot, beforeRecords map[string]cid.Cid, oldPathNodes map[string]bool, nodes map[string][]byte, afterRecords map[string]cid.Cid) {
	r.cacheMu.Lock()
	if !r.cacheHead.Equals(current.Head.Commit) || r.cacheIndex == nil {
		r.cacheMu.Unlock()
		if _, err := r.currentSelection(ctx, current); err != nil {
			r.invalidateSelection()
			return
		}
		r.cacheMu.Lock()
		if !r.cacheHead.Equals(current.Head.Commit) || r.cacheIndex == nil {
			r.cacheMu.Unlock()
			r.invalidateSelection()
			return
		}
	}
	index := r.cacheIndex
	for _, old := range beforeRecords {
		if !old.Defined() {
			continue
		}
		key := old.KeyString()
		if index.records[key] <= 1 {
			delete(index.records, key)
		} else {
			index.records[key]--
		}
	}
	for key := range oldPathNodes {
		delete(index.nodes, key)
	}
	for key := range nodes {
		id, err := cid.Decode(key)
		if err != nil {
			continue
		}
		index.nodes[id.KeyString()] = true
	}
	index.commit = selected.Head.Commit
	for _, id := range afterRecords {
		index.records[id.KeyString()]++
	}
	r.cacheHead = selected.Head.Commit
	r.cacheRev = selected.Head.Rev.Integer()
	r.cacheStaleHead = cid.Undef
	r.cacheStaleIndex = nil
	r.cacheMu.Unlock()
}

func (r *Repository) selectionHas(ctx context.Context, selected Snapshot, id cid.Cid) (bool, error) {
	r.cacheMu.Lock()
	if r.cacheHead.Equals(selected.Head.Commit) && r.cacheIndex != nil {
		found := r.cacheIndex.records[id.KeyString()] > 0 || r.cacheIndex.nodes[id.KeyString()]
		r.cacheMu.Unlock()
		return found, nil
	}
	if r.cacheStaleHead.Equals(selected.Head.Commit) && r.cacheStaleIndex != nil {
		found := r.cacheStaleIndex.records[id.KeyString()] > 0 || r.cacheStaleIndex.nodes[id.KeyString()]
		r.cacheMu.Unlock()
		return found, nil
	}
	r.cacheMu.Unlock()
	index, err := r.buildSelectionIndex(ctx, selected)
	if err != nil {
		return false, err
	}
	r.cacheMu.Lock()
	// Do not replace a newer cache with an older observed snapshot; stale
	// public reads must not regress the write-path cache.
	if r.cacheHead.Equals(selected.Head.Commit) && r.cacheIndex != nil {
		found := r.cacheIndex.records[id.KeyString()] > 0 || r.cacheIndex.nodes[id.KeyString()]
		r.cacheMu.Unlock()
		return found, nil
	}
	if r.cacheIndex == nil || selected.Head.Rev.Integer() > r.cacheRev {
		r.cacheHead = selected.Head.Commit
		r.cacheRev = selected.Head.Rev.Integer()
		r.cacheIndex = index
		r.cacheStaleHead = cid.Undef
		r.cacheStaleIndex = nil
	} else {
		r.cacheStaleHead = selected.Head.Commit
		r.cacheStaleIndex = index
	}
	found := index.records[id.KeyString()] > 0 || index.nodes[id.KeyString()]
	r.cacheMu.Unlock()
	return found, nil
}

func (r *Repository) invalidateSelection() {
	r.cacheMu.Lock()
	r.cacheHead = cid.Undef
	r.cacheRev = 0
	r.cacheIndex = nil
	r.cacheStaleHead = cid.Undef
	r.cacheStaleIndex = nil
	r.cacheMu.Unlock()
}

func (r *Repository) buildSelectionIndex(ctx context.Context, selected Snapshot) (*selectionIndex, error) {
	image, err := r.loadTreeImage(ctx, selected.Head.Data, selected.Records, false)
	if err != nil {
		return nil, err
	}
	index := &selectionIndex{
		commit:  selected.Head.Commit,
		records: make(map[string]int, len(selected.Records)),
		nodes:   make(map[string]bool, len(image.nodeIDs)),
	}
	for _, id := range image.records {
		index.records[id.KeyString()]++
	}
	for _, id := range image.nodeIDs {
		index.nodes[id.KeyString()] = true
	}
	return index, nil
}

func (r *Repository) currentSelection(ctx context.Context, selected Snapshot) (*selectionIndex, error) {
	r.cacheMu.Lock()
	if r.cacheHead.Equals(selected.Head.Commit) && r.cacheIndex != nil {
		index := r.cacheIndex
		r.cacheMu.Unlock()
		return index, nil
	}
	r.cacheMu.Unlock()
	index, err := r.buildSelectionIndex(ctx, selected)
	if err != nil {
		return nil, err
	}
	r.cacheMu.Lock()
	if r.cacheIndex == nil || selected.Head.Rev.Integer() > r.cacheRev {
		r.cacheHead = selected.Head.Commit
		r.cacheRev = selected.Head.Rev.Integer()
		r.cacheIndex = index
	}
	r.cacheMu.Unlock()
	return index, nil
}
