package core

import (
	"bytes"
	"context"
	"errors"

	"github.com/ipfs/go-cid"
	car "github.com/ipld/go-car"
	carutil "github.com/ipld/go-car/util"
	"github.com/multiformats/go-multihash"
)

var ErrBlockNotFound = errors.New("block not found in current repository")

// GetBlocks returns only currently selected signed commit, tree or record
// blocks, without traversing blob links or exposing retained historical and
// unaccepted immutable bytes. A missing requested block fails the whole call.
func (r *Repository) GetBlocks(ctx context.Context, requested []cid.Cid) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(requested) == 0 || len(requested) > 200 {
		return nil, ErrInvalid
	}
	order := make([]cid.Cid, 0, len(requested))
	for _, id := range requested {
		if !id.Defined() {
			return nil, ErrInvalid
		}
		prefix := id.Prefix()
		if prefix.Version != 1 || prefix.Codec != cid.DagCBOR || prefix.MhType != multihash.SHA2_256 || prefix.MhLength != 32 {
			return nil, ErrInvalid
		}
		duplicate := false
		for _, prior := range order {
			if prior.Equals(id) {
				duplicate = true
				break
			}
		}
		if !duplicate {
			order = append(order, id)
		}
	}
	selected, _, signed, err := r.currentVerified(ctx)
	if err != nil {
		return nil, err
	}
	blocks := make([]treeBlock, 0, len(order))
	for _, id := range order {
		if id.Equals(selected.Head.Commit) {
			blocks = append(blocks, treeBlock{id: id, raw: signed})
			continue
		}
		selectedID, err := r.selectionHas(ctx, selected, id)
		if err != nil {
			return nil, err
		}
		if !selectedID {
			return nil, ErrBlockNotFound
		}
		raw, err := r.checkedBlock(ctx, id)
		if err != nil {
			return nil, err
		}
		blocks = append(blocks, treeBlock{id: id, raw: raw})
	}
	var out bytes.Buffer
	if err = car.WriteHeader(&car.CarHeader{Version: 1, Roots: []cid.Cid{}}, &out); err != nil {
		return nil, err
	}
	for _, block := range blocks {
		if out.Len()+len(block.id.Bytes())+len(block.raw)+16 > 8<<20 {
			return nil, ErrTooLarge
		}
		if err = carutil.LdWrite(&out, block.id.Bytes(), block.raw); err != nil {
			return nil, err
		}
	}
	return out.Bytes(), ctx.Err()
}
