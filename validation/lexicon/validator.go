// Package lexicon validates records against an explicitly loaded local schema catalog.
package lexicon

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	indigolex "github.com/bluesky-social/indigo/atproto/lexicon"
	"github.com/bluesky-social/indigo/atproto/syntax"
	hearth "go.lumeweb.com/hearth/core"
)

// Validator never fetches unknown schema definitions or guesses their fields.
type Validator struct {
	catalog indigolex.Catalog
	records map[string]indigolex.SchemaRecord
}

var _ hearth.SchemaValidator = (*Validator)(nil)

func New(documents ...[]byte) (*Validator, error) {
	catalog := indigolex.NewBaseCatalog()
	v := &Validator{catalog: catalog, records: map[string]indigolex.SchemaRecord{}}
	for _, bytes := range documents {
		var schema indigolex.SchemaFile
		if err := json.Unmarshal(bytes, &schema); err != nil {
			return nil, fmt.Errorf("decode schema: %w", err)
		}
		if err := catalog.AddSchemaFile(schema); err != nil {
			return nil, fmt.Errorf("load schema: %w", err)
		}
		if record, found := schema.Defs["main"].Inner.(indigolex.SchemaRecord); found {
			v.records[schema.ID] = record
		}
	}
	return v, nil
}
func (v *Validator) ValidateRecord(ctx context.Context, collection syntax.NSID, key syntax.RecordKey, value map[string]any) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if v == nil {
		return hearth.ErrInvalid
	}
	schema, found := v.records[collection.String()]
	if !found {
		return hearth.ErrSchemaUnknown
	}
	var err error
	switch schema.Key {
	case "any":
	case "tid":
		_, err = syntax.ParseTID(key.String())
	case "nsid":
		_, err = syntax.ParseNSID(key.String())
	default:
		if key.String() != strings.TrimPrefix(schema.Key, "literal:") {
			err = hearth.ErrInvalid
		}
	}
	if err != nil {
		return fmt.Errorf("%w: schema key: %v", hearth.ErrInvalid, err)
	}
	if err = indigolex.ValidateRecord(v.catalog, value, collection.String(), 0); err != nil {
		return fmt.Errorf("%w: schema: %v", hearth.ErrInvalid, err)
	}
	return ctx.Err()
}
