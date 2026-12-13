package core

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"

	indigorepo "github.com/bluesky-social/indigo/atproto/repo"
	"github.com/bluesky-social/indigo/atproto/repo/mst"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
	car "github.com/ipld/go-car"
	carutil "github.com/ipld/go-car/util"
)

// MaxEventFrameBytes bounds accepted event payloads and published replay frames.
const MaxEventFrameBytes = 5_000_000

const maxEventFrameBytes = MaxEventFrameBytes

// eventWanted names the blocks every change event must carry: the signed
// commit, the current MST nodes on each changed path, and the new record
// values. A sync hint carries only the signed commit.
func eventWanted(snapshot Snapshot, intent Intent) (map[string]bool, error) {
	if !intent.Commit.Equals(snapshot.Head.Commit) || !validHeadShape(snapshot) || len(intent.Operations) > 200 {
		return nil, ErrInvalid
	}
	want := map[string]bool{snapshot.Head.Commit.KeyString(): true}
	if intent.Sync {
		return want, nil
	}
	for index, change := range intent.Operations {
		if _, _, err := syntax.ParseRepoPath(change.Path); err != nil || index > 0 && intent.Operations[index-1].Path >= change.Path {
			return nil, ErrInvalid
		}
		actual, exists := snapshot.Records[change.Path]
		if change.After.Defined() {
			if !exists || !actual.Equals(change.After) {
				return nil, ErrConflict
			}
			want[change.After.KeyString()] = true
			continue
		}
		if exists {
			return nil, ErrConflict
		}
	}
	return want, nil
}

// eventCARFrom reads new blocks from staged (falling back to the repository)
// so a write can build its event before any bytes enter the permanent store.
func (r *Repository) eventCARFrom(ctx context.Context, snapshot Snapshot, intent Intent, staged *staging) ([]byte, map[string]bool, error) {
	want, err := eventWanted(snapshot, intent)
	if err != nil {
		return nil, nil, err
	}
	get := r.checkedBlock
	if staged != nil {
		get = staged.get
	}
	if !intent.Sync {
		for _, change := range intent.Operations {
			nodes, _, err := r.readTreePathFrom(ctx, snapshot.Head.Data, []byte(change.Path), get)
			if err != nil {
				return nil, nil, err
			}
			for _, node := range nodes {
				want[node.id.KeyString()] = true
			}
		}
	}
	order := make([]cid.Cid, 0, len(want))
	order = append(order, snapshot.Head.Commit)
	for _, key := range slices.Sorted(maps.Keys(want)) {
		id, err := cid.Cast([]byte(key))
		if err != nil || !id.Defined() {
			return nil, nil, ErrInvalid
		}
		if !id.Equals(snapshot.Head.Commit) {
			order = append(order, id)
		}
	}
	var out bytes.Buffer
	if err = car.WriteHeader(&car.CarHeader{Version: 1, Roots: []cid.Cid{snapshot.Head.Commit}}, &out); err != nil {
		return nil, nil, err
	}
	for _, id := range order {
		if err = ctx.Err(); err != nil {
			return nil, nil, err
		}
		raw, err := get(ctx, id)
		if err != nil {
			return nil, nil, err
		}
		if out.Len()+len(id.Bytes())+len(raw)+16 > maxEventFrameBytes {
			return nil, nil, ErrTooLarge
		}
		if err = carutil.LdWrite(&out, id.Bytes(), raw); err != nil {
			return nil, nil, err
		}
	}
	return out.Bytes(), want, ctx.Err()
}

func carReaderFor(raw []byte, expected cid.Cid) (*car.CarReader, error) {
	reader, err := car.NewCarReader(bytes.NewReader(raw))
	if err != nil || reader.Header.Version != 1 || len(reader.Header.Roots) != 1 || !reader.Header.Roots[0].Equals(expected) {
		return nil, ErrInvalid
	}
	return reader, nil
}

// checkedCARBlock verifies bytes that did not come from CarReader.Next, which already checks hashes.
func checkedCARBlock(block cid.Cid, raw []byte) error {
	if !block.Defined() {
		return ErrInvalid
	}
	actual, err := block.Prefix().Sum(raw)
	if err != nil || !actual.Equals(block) {
		return ErrInvalid
	}
	return nil
}

// partialPathNodes walks a CAR-backed partial MST and returns the nodes that
// decide key, plus the value when present. A missing child CID proves absence;
// a referenced but absent child block is an incomplete proof.
func partialPathNodes(root *mst.Node, key []byte) ([]cid.Cid, *cid.Cid, error) {
	if root == nil || root.CID == nil || !root.CID.Defined() || len(key) == 0 {
		return nil, nil, ErrInvalid
	}
	nodes := make([]cid.Cid, 0, 8)
	current := root
	for depth := 0; ; depth++ {
		if depth > maxMSTDepth {
			return nil, nil, fmt.Errorf("%w: event MST depth", ErrInvalid)
		}
		nodes = append(nodes, *current.CID)
		values := make([]int, 0, len(current.Entries))
		for index, entry := range current.Entries {
			if entry.IsValue() {
				values = append(values, index)
			}
		}
		position := -1
		for valueIndex, entryIndex := range values {
			if bytes.Compare(current.Entries[entryIndex].Key, key) >= 0 {
				position = valueIndex
				break
			}
		}
		if position >= 0 && bytes.Equal(current.Entries[values[position]].Key, key) {
			value := current.Entries[values[position]].Value
			if value == nil || !value.Defined() {
				return nil, nil, ErrInvalid
			}
			return nodes, value, nil
		}
		start, end := 0, len(current.Entries)
		if position == 0 {
			end = values[0]
		} else if position > 0 {
			start = values[position-1] + 1
			end = values[position]
		} else if len(values) > 0 {
			start = values[len(values)-1] + 1
		}
		var child *mst.Node
		var childCID *cid.Cid
		for index := start; index < end; index++ {
			entry := current.Entries[index]
			if entry.IsChild() {
				child, childCID = entry.Child, entry.ChildCID
				break
			}
		}
		if child == nil {
			if childCID == nil {
				return nodes, nil, nil
			}
			return nil, nil, fmt.Errorf("%w: incomplete event MST", ErrInvalid)
		}
		if child.CID == nil || !child.CID.Equals(*childCID) {
			return nil, nil, ErrInvalid
		}
		current = child
	}
}

func verifyEventCAR(ctx context.Context, snapshot Snapshot, intent Intent) error {
	if len(intent.CAR) == 0 || len(intent.CAR) > maxEventFrameBytes {
		return fmt.Errorf("%w: verify 1", ErrInvalid)
	}
	reader, err := carReaderFor(intent.CAR, snapshot.Head.Commit)
	if err != nil {
		return err
	}
	blocks := make(map[string][]byte, 8)
	first := true
	for {
		if err = ctx.Err(); err != nil {
			return err
		}
		block, e := reader.Next()
		if errors.Is(e, io.EOF) {
			break
		}
		if e != nil {
			return fmt.Errorf("%w: verify 2", ErrInvalid)
		}
		id := block.Cid()
		if first {
			if !id.Equals(snapshot.Head.Commit) {
				return fmt.Errorf("%w: verify 3", ErrInvalid)
			}
			first = false
		}
		if _, duplicate := blocks[id.KeyString()]; duplicate {
			return fmt.Errorf("%w: verify 4", ErrInvalid)
		}
		blocks[id.KeyString()] = block.RawData()
	}
	if first {
		return fmt.Errorf("%w: verify 5", ErrInvalid)
	}
	commitRaw := blocks[snapshot.Head.Commit.KeyString()]
	var commit indigorepo.Commit
	reader = nil
	if err = commit.UnmarshalCBOR(bytes.NewReader(commitRaw)); err != nil || commit.VerifyStructure() != nil || commit.DID != snapshot.DID.String() || commit.Rev != snapshot.Head.Rev.String() || !commit.Data.Equals(snapshot.Head.Data) {
		return fmt.Errorf("%w: verify 6", ErrInvalid)
	}
	want, err := eventWanted(snapshot, intent)
	if err != nil {
		return err
	}
	if intent.Sync || len(intent.Operations) == 0 {
		if len(blocks) != 1 {
			return fmt.Errorf("%w: verify 7", ErrInvalid)
		}
		return ctx.Err()
	}
	_, repo, err := indigorepo.LoadRepoFromCAR(ctx, bytes.NewReader(intent.CAR))
	if err != nil {
		return fmt.Errorf("%w: verify 8", ErrInvalid)
	}
	proofNodes := make(map[string]bool)
	after := make(map[string]bool)
	for _, change := range intent.Operations {
		collection, rkey, err := syntax.ParseRepoPath(change.Path)
		if err != nil {
			return fmt.Errorf("%w: verify 9", ErrInvalid)
		}
		nodes, value, err := partialPathNodes(repo.MST.Root, []byte(change.Path))
		if err != nil {
			return err
		}
		for _, id := range nodes {
			proofNodes[id.KeyString()] = true
		}
		if change.After.Defined() {
			if value == nil || !value.Equals(change.After) {
				return fmt.Errorf("%w: verify 10", ErrInvalid)
			}
			after[change.After.KeyString()] = true
			if _, ok := blocks[change.After.KeyString()]; !ok {
				return fmt.Errorf("%w: verify 11", ErrInvalid)
			}
			if _, err = repo.GetRecordCID(ctx, collection, rkey); err != nil {
				return fmt.Errorf("%w: verify 12", ErrInvalid)
			}
		} else if value != nil {
			return fmt.Errorf("%w: verify 13", ErrInvalid)
		}
	}
	for key := range want {
		if !proofNodes[key] && !after[key] && key != snapshot.Head.Commit.KeyString() {
			return fmt.Errorf("%w: verify 14", ErrInvalid)
		}
	}
	for key := range proofNodes {
		if _, ok := blocks[key]; !ok {
			return fmt.Errorf("%w: verify 15", ErrInvalid)
		}
	}
	for key := range blocks {
		if key == snapshot.Head.Commit.KeyString() || proofNodes[key] || after[key] {
			continue
		}
		return fmt.Errorf("%w: verify 16", ErrInvalid)
	}
	return ctx.Err()
}
