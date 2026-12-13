package core

import (
	"bytes"
	"context"
	"fmt"
	"maps"
	"slices"

	indigorepo "github.com/bluesky-social/indigo/atproto/repo"
	"github.com/bluesky-social/indigo/atproto/repo/mst"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
)

// maxMSTNodeBytes bounds one decoded MST node. Nodes contain one entry per
// record at a level; a megabyte is far above any protocol-valid node while
// keeping a corrupt block from forcing an unbounded allocation.
const maxMSTNodeBytes = 1 << 20

// maxMSTDepth bounds recursive path and full-tree reads. Indigo's MST is
// height-balanced, so a legitimate repository never approaches this.
const maxMSTDepth = 512

type treeBlock struct {
	id  cid.Cid
	raw []byte
}

// readTreePath returns the root-to-leaf node chain that decides key, and the
// value at key when present. It reads only the nodes on that path.
func (r *Repository) readTreePath(ctx context.Context, root cid.Cid, key []byte) ([]treeBlock, *cid.Cid, error) {
	return r.readTreePathFrom(ctx, root, key, r.checkedBlock)
}

func (r *Repository) readTreePathFrom(ctx context.Context, root cid.Cid, key []byte, get func(context.Context, cid.Cid) ([]byte, error)) ([]treeBlock, *cid.Cid, error) {
	if len(key) == 0 || !root.Defined() {
		return nil, nil, ErrInvalid
	}
	nodes := make([]treeBlock, 0, 8)
	current := root
	for depth := 0; ; depth++ {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		if depth > maxMSTDepth {
			return nil, nil, fmt.Errorf("%w: MST depth", ErrInvalid)
		}
		raw, err := get(ctx, current)
		if err != nil {
			return nil, nil, err
		}
		if len(raw) > maxMSTNodeBytes {
			return nil, nil, fmt.Errorf("%w: MST node too large", ErrInvalid)
		}
		nd, err := mst.NodeDataFromCBOR(bytes.NewReader(raw))
		if err != nil {
			return nil, nil, fmt.Errorf("%w: MST node CBOR", ErrInvalid)
		}
		nodes = append(nodes, treeBlock{id: current, raw: raw})
		keys := make([][]byte, len(nd.Entries))
		prev := []byte{}
		for index, entry := range nd.Entries {
			if entry.PrefixLen < 0 || entry.PrefixLen > int64(len(prev)) {
				return nil, nil, fmt.Errorf("%w: MST prefix", ErrInvalid)
			}
			rebuilt := make([]byte, 0, int(entry.PrefixLen)+len(entry.KeySuffix))
			rebuilt = append(rebuilt, prev[:entry.PrefixLen]...)
			rebuilt = append(rebuilt, entry.KeySuffix...)
			if len(rebuilt) == 0 || index > 0 && bytes.Compare(keys[index-1], rebuilt) >= 0 {
				return nil, nil, fmt.Errorf("%w: MST ordering", ErrInvalid)
			}
			keys[index] = rebuilt
			prev = rebuilt
		}
		index := -1
		for i, candidate := range keys {
			if bytes.Compare(candidate, key) >= 0 {
				index = i
				break
			}
		}
		if index >= 0 && bytes.Equal(keys[index], key) {
			value := nd.Entries[index].Value
			if !value.Defined() {
				return nil, nil, fmt.Errorf("%w: MST value", ErrInvalid)
			}
			return nodes, &value, nil
		}
		var child *cid.Cid
		if index == 0 {
			child = nd.Left
		} else if index > 0 {
			child = nd.Entries[index-1].Right
		} else if len(nd.Entries) == 0 {
			child = nd.Left
		} else {
			child = nd.Entries[len(nd.Entries)-1].Right
		}
		if child == nil {
			return nodes, nil, nil
		}
		if !child.Defined() {
			return nil, nil, fmt.Errorf("%w: MST child", ErrInvalid)
		}
		current = *child
	}
}

type treeImage struct {
	nodeBytes map[string][]byte
	nodeIDs   []cid.Cid
	records   map[string]cid.Cid
}

// loadTreeImage reads and validates every node reachable from root and checks
// that the MST contains exactly the records in the selected index. It is used
// for full exports and for the current-block selection index, never for a
// single-record read.
func (r *Repository) loadTreeImage(ctx context.Context, root cid.Cid, records map[string]cid.Cid, keepBytes bool) (*treeImage, error) {
	if !root.Defined() {
		return nil, ErrInvalid
	}
	image := &treeImage{records: make(map[string]cid.Cid, len(records))}
	if keepBytes {
		image.nodeBytes = make(map[string][]byte)
	}
	seenNodes := make(map[string]bool)
	lastKey := []byte{}
	seenRecords := 0

	var walk func(id cid.Cid, depth int) error
	walk = func(id cid.Cid, depth int) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if depth > maxMSTDepth {
			return fmt.Errorf("%w: MST depth", ErrInvalid)
		}
		key := id.KeyString()
		if seenNodes[key] {
			return fmt.Errorf("%w: repeated MST node", ErrInvalid)
		}
		seenNodes[key] = true
		raw, err := r.checkedBlock(ctx, id)
		if err != nil {
			return err
		}
		if len(raw) > maxMSTNodeBytes {
			return fmt.Errorf("%w: MST node too large", ErrInvalid)
		}
		nd, err := mst.NodeDataFromCBOR(bytes.NewReader(raw))
		if err != nil {
			return fmt.Errorf("%w: MST node CBOR", ErrInvalid)
		}
		if keepBytes {
			image.nodeBytes[id.String()] = raw
		}
		image.nodeIDs = append(image.nodeIDs, id)
		if nd.Left != nil {
			if !nd.Left.Defined() {
				return fmt.Errorf("%w: MST child", ErrInvalid)
			}
			if err = walk(*nd.Left, depth+1); err != nil {
				return err
			}
		}
		prev := []byte{}
		for index, entry := range nd.Entries {
			if entry.PrefixLen < 0 || entry.PrefixLen > int64(len(prev)) {
				return fmt.Errorf("%w: MST prefix", ErrInvalid)
			}
			rebuilt := make([]byte, 0, int(entry.PrefixLen)+len(entry.KeySuffix))
			rebuilt = append(rebuilt, prev[:entry.PrefixLen]...)
			rebuilt = append(rebuilt, entry.KeySuffix...)
			if len(rebuilt) == 0 || index > 0 && bytes.Compare(prev, rebuilt) >= 0 {
				return fmt.Errorf("%w: MST ordering", ErrInvalid)
			}
			if len(lastKey) > 0 && bytes.Compare(lastKey, rebuilt) >= 0 {
				return fmt.Errorf("%w: MST global ordering", ErrInvalid)
			}
			if _, _, err = syntax.ParseRepoPath(string(rebuilt)); err != nil || !entry.Value.Defined() {
				return fmt.Errorf("%w: MST record", ErrInvalid)
			}
			if records != nil {
				want, found := records[string(rebuilt)]
				if !found || !want.Equals(entry.Value) {
					return fmt.Errorf("%w: MST record index mismatch", ErrInvalid)
				}
			}
			if _, duplicate := image.records[string(rebuilt)]; duplicate {
				return fmt.Errorf("%w: repeated MST record", ErrInvalid)
			}
			image.records[string(rebuilt)] = entry.Value
			seenRecords++
			lastKey = rebuilt
			prev = rebuilt
			if entry.Right != nil {
				if !entry.Right.Defined() {
					return fmt.Errorf("%w: MST child", ErrInvalid)
				}
				if err = walk(*entry.Right, depth+1); err != nil {
					return err
				}
			}
		}
		return nil
	}
	if err := walk(root, 0); err != nil {
		return nil, err
	}
	if records != nil && seenRecords != len(records) {
		return nil, fmt.Errorf("%w: MST record index length", ErrInvalid)
	}
	return image, ctx.Err()
}

// verifiedCommit checks the selected commit block, its signature, identity,
// revision and data root without rebuilding the MST. Callers that need the
// record index prove individual paths from commit.Data.
func (r *Repository) verifiedCommit(ctx context.Context, selected Snapshot) (indigorepo.Commit, []byte, error) {
	if r == nil || selected.DID != r.did || !validHeadShape(selected) {
		return indigorepo.Commit{}, nil, ErrConflict
	}
	signed, err := r.checkedBlock(ctx, selected.Head.Commit)
	if err != nil {
		return indigorepo.Commit{}, nil, err
	}
	var commit indigorepo.Commit
	reader := bytes.NewReader(signed)
	if err = commit.UnmarshalCBOR(reader); err != nil || reader.Len() != 0 {
		return indigorepo.Commit{}, nil, fmt.Errorf("%w: selected commit CBOR: %v (trailing bytes: %d)", ErrInvalid, err, reader.Len())
	}
	if err = commit.VerifyStructure(); err != nil {
		return indigorepo.Commit{}, nil, fmt.Errorf("%w: selected commit structure: %v", ErrInvalid, err)
	}
	if commit.DID != r.did.String() || commit.Rev != selected.Head.Rev.String() || !commit.Data.Equals(selected.Head.Data) {
		return indigorepo.Commit{}, nil, fmt.Errorf("%w: selected commit identity/revision/root mismatch", ErrInvalid)
	}
	public, err := r.signer.PublicKey(ctx)
	if err != nil {
		return indigorepo.Commit{}, nil, err
	}
	if err = commit.VerifySignature(public); err != nil {
		return indigorepo.Commit{}, nil, err
	}
	return commit, signed, ctx.Err()
}

// sortedImageBlocks returns nodes sorted by CID followed by unique record
// blocks sorted by CID, matching the previous export ordering.
func sortedImageBlocks(image *treeImage) []treeBlock {
	blocks := make([]treeBlock, 0, len(image.nodeIDs)+len(image.records))
	for _, key := range slices.Sorted(maps.Keys(image.nodeBytes)) {
		id, err := cid.Decode(key)
		if err != nil {
			continue
		}
		blocks = append(blocks, treeBlock{id: id, raw: image.nodeBytes[key]})
	}
	nodeSet := make(map[string]bool, len(image.nodeIDs))
	for _, id := range image.nodeIDs {
		nodeSet[id.String()] = true
	}
	unique := make(map[string]cid.Cid, len(image.records))
	for _, id := range image.records {
		unique[id.KeyString()] = id
	}
	for _, key := range slices.Sorted(maps.Keys(unique)) {
		if nodeSet[key] {
			continue
		}
		blocks = append(blocks, treeBlock{id: unique[key]})
	}
	return blocks
}
