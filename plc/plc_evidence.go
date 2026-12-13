package plc

import (
	"context"
	"encoding/json"
	hearth "go.lumeweb.com/hearth/core"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
)

// Host-authenticated current directory selection; a self-asserted operation
// and its CID alone cannot prove actor control or publication.
type PLCCurrent struct {
	DID       syntax.DID
	CID       cid.Cid
	Operation json.RawMessage
}
type PLCCurrentReader interface {
	CurrentPLC(context.Context, syntax.DID) (PLCCurrent, error)
}

func verifyPLCCurrent(current PLCCurrent, did syntax.DID) (plcOperation, cid.Cid, error) {
	if current.DID != did {
		return plcOperation{}, cid.Undef, hearth.ErrDenied
	}
	op, id, err := plcSignedOperation(current.Operation)
	if err != nil {
		return plcOperation{}, cid.Undef, err
	}
	if !id.Equals(current.CID) {
		return plcOperation{}, cid.Undef, hearth.ErrInvalid
	}
	return op, id, nil
}
func plcReadCurrent(ctx context.Context, did syntax.DID, reader PLCCurrentReader) (plcOperation, cid.Cid, error) {
	selected, err := reader.CurrentPLC(ctx, did)
	if err != nil {
		return plcOperation{}, cid.Undef, err
	}
	op, id, err := verifyPLCCurrent(selected, did)
	if err != nil {
		return plcOperation{}, cid.Undef, err
	}
	if err = ctx.Err(); err != nil {
		return plcOperation{}, cid.Undef, err
	}
	return op, id, nil
}
