package core

import (
	"fmt"

	"github.com/bluesky-social/indigo/atproto/atdata"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"go.lumeweb.com/hearth/internal/strictjson"
)

// CheckObjectJSON rejects ambiguous or lossy JSON before the signed data model
// is constructed. Its caller must also impose a byte-size limit.
func CheckObjectJSON(raw []byte, maxDepth int) error {
	if !strictjson.ValidObject(raw, maxDepth) {
		return ErrInvalid
	}
	return nil
}

func canonicalRecord(raw []byte, collection syntax.NSID) (map[string]any, []byte, error) {
	if len(raw) == 0 || len(raw) > 1<<20 || CheckObjectJSON(raw, 32) != nil {
		return nil, nil, ErrInvalid
	}
	obj, err := atdata.UnmarshalJSON(raw)
	if err != nil || obj["$type"] != collection.String() {
		return nil, nil, fmt.Errorf("%w: record data model or type", ErrInvalid)
	}
	encoded, err := atdata.MarshalCBOR(obj)
	if err != nil || len(encoded) > 1<<20 {
		return nil, nil, ErrInvalid
	}
	return obj, encoded, nil
}
