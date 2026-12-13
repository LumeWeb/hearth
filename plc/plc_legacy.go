package plc

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	hearth "go.lumeweb.com/hearth/core"
	"slices"
	"strings"

	"github.com/ipfs/go-cid"
	cbor "github.com/ipfs/go-ipld-cbor"
)

// Legacy create's original signed shape determines its CID. Effective fields
// are projected solely for owner/rotation checks, never for signature hashing.
func plcSignedOperation(raw json.RawMessage) (plcOperation, cid.Cid, error) {
	fields, err := plcObject(raw)
	if err != nil {
		return plcOperation{}, cid.Undef, err
	}
	var kind string
	if json.Unmarshal(fields["type"], &kind) != nil {
		return plcOperation{}, cid.Undef, hearth.ErrInvalid
	}
	if kind != "create" {
		op, err := parsePLCOperation(raw)
		if err != nil {
			return plcOperation{}, cid.Undef, err
		}
		encoded, err := op.cbor(true)
		if err != nil {
			return plcOperation{}, cid.Undef, err
		}
		id, err := plcCID(encoded)
		return op, id, err
	}
	if len(fields) != 7 || !bytes.Equal(bytes.TrimSpace(fields["prev"]), []byte("null")) {
		return plcOperation{}, cid.Undef, hearth.ErrInvalid
	}
	original := map[string]any{"prev": nil}
	for _, name := range []string{"type", "signingKey", "recoveryKey", "handle", "service", "sig"} {
		var value string
		if json.Unmarshal(fields[name], &value) != nil || !plcString(value, 2048) {
			return plcOperation{}, cid.Undef, hearth.ErrInvalid
		}
		original[name] = value
	}
	rawSignature := original["sig"].(string)
	signature, err := base64.RawURLEncoding.Strict().DecodeString(rawSignature)
	if err != nil || len(signature) != 64 || base64.RawURLEncoding.EncodeToString(signature) != rawSignature {
		return plcOperation{}, cid.Undef, hearth.ErrInvalid
	}
	signing, recovery := original["signingKey"].(string), original["recoveryKey"].(string)
	keys := []string{recovery}
	if signing != recovery {
		keys = append(keys, signing)
	}
	alias, service := original["handle"].(string), original["service"].(string)
	if !strings.HasPrefix(alias, "at://") {
		alias = "at://" + strings.Replace(strings.Replace(alias, "http://", "", 1), "https://", "", 1)
	}
	if !strings.HasPrefix(service, "http://") && !strings.HasPrefix(service, "https://") {
		service = "https://" + service
	}
	op := plcOperation{RotationKeys: keys, AlsoKnownAs: []string{alias}, VerificationMethods: map[string]string{"atproto": signing}, Services: map[string]plcEndpoint{"atproto_pds": {Type: "AtprotoPersonalDataServer", Endpoint: service}}}
	if err = op.validate(); err != nil {
		return plcOperation{}, cid.Undef, err
	}
	encoded, err := cbor.DumpObject(original)
	if err != nil {
		return plcOperation{}, cid.Undef, err
	}
	id, err := plcCID(encoded)
	return op, id, err
}
func PLCOperationCID(raw json.RawMessage) (cid.Cid, error) {
	_, id, err := plcSignedOperation(raw)
	return id, err
}
func PLCRotationKeys(raw json.RawMessage) ([]string, error) {
	op, _, err := plcSignedOperation(raw)
	if err != nil {
		return nil, err
	}
	return slices.Clone(op.RotationKeys), nil
}
