package plc

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	hearth "go.lumeweb.com/hearth/core"
	"net/url"
	"strconv"
	"unicode/utf8"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	"github.com/ipfs/go-cid"
	cbor "github.com/ipfs/go-ipld-cbor"
	"github.com/multiformats/go-multihash"
)

const plcMaxJSON = 32768

var ErrUnsupported = errors.New("unsupported protocol operation")

type plcEndpoint struct{ Type, Endpoint string }
type plcOperation struct {
	RotationKeys, AlsoKnownAs []string
	VerificationMethods       map[string]string
	Services                  map[string]plcEndpoint
	Prev, Sig                 string
}

func plcKey(value string) (atcrypto.PublicKey, error) {
	key, err := atcrypto.ParsePublicDIDKey(value)
	if err != nil || key.DIDKey() != value {
		return nil, hearth.ErrInvalid
	}
	switch key.(type) {
	case *atcrypto.PublicKeyK256, *atcrypto.PublicKeyP256:
		return key, nil
	}
	return nil, hearth.ErrInvalid
}
func plcString(value string, max int) bool {
	if value == "" || len(value) > max || !utf8.ValidString(value) {
		return false
	}
	for _, r := range value {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}
func plcURI(value string) bool {
	parsed, err := url.Parse(value)
	return plcString(value, 2048) && err == nil && parsed.IsAbs()
}
func (op plcOperation) validate() error {
	if len(op.RotationKeys) < 1 || len(op.RotationKeys) > 5 || op.AlsoKnownAs == nil || len(op.AlsoKnownAs) > 32 || op.VerificationMethods == nil || len(op.VerificationMethods) > 32 || op.Services == nil || len(op.Services) > 32 {
		return hearth.ErrInvalid
	}
	keys := map[string]bool{}
	for _, raw := range op.RotationKeys {
		if _, err := plcKey(raw); err != nil || keys[raw] {
			return hearth.ErrInvalid
		}
		keys[raw] = true
	}
	for _, alias := range op.AlsoKnownAs {
		if !plcURI(alias) {
			return hearth.ErrInvalid
		}
	}
	for name, key := range op.VerificationMethods {
		if !plcString(name, 256) {
			return hearth.ErrInvalid
		}
		if _, err := plcKey(key); err != nil {
			return hearth.ErrInvalid
		}
	}
	for name, service := range op.Services {
		if !plcString(name, 256) || !plcString(service.Type, 256) || !plcURI(service.Endpoint) {
			return hearth.ErrInvalid
		}
	}
	return nil
}
func (op plcOperation) wire(signed bool) map[string]any {
	methods := make(map[string]any, len(op.VerificationMethods))
	for name, value := range op.VerificationMethods {
		methods[name] = value
	}
	services := make(map[string]any, len(op.Services))
	for name, value := range op.Services {
		services[name] = map[string]any{"type": value.Type, "endpoint": value.Endpoint}
	}
	var prev any
	if op.Prev != "" {
		prev = op.Prev
	}
	data := map[string]any{"type": "plc_operation", "rotationKeys": op.RotationKeys, "alsoKnownAs": op.AlsoKnownAs, "verificationMethods": methods, "services": services, "prev": prev}
	if signed {
		data["sig"] = op.Sig
	}
	return data
}
func (op plcOperation) cbor(signed bool) ([]byte, error) { return cbor.DumpObject(op.wire(signed)) }
func plcCID(raw []byte) (cid.Cid, error) {
	return (cid.Prefix{Version: 1, Codec: cid.DagCBOR, MhType: multihash.SHA2_256, MhLength: 32}).Sum(raw)
}
func validPLCCID(raw string) bool {
	id, err := cid.Decode(raw)
	if err != nil {
		return false
	}
	p := id.Prefix()
	return p.Version == 1 && p.Codec == cid.DagCBOR && p.MhType == multihash.SHA2_256 && p.MhLength == 32 && id.String() == raw
}

// encoding/json silently substitutes malformed UTF-16 escapes; reject them
// before interpreting authenticated operation fields.
func validPLCUnicode(raw []byte) bool {
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		i++
		if i >= len(raw) {
			return false
		}
		if raw[i] != 'u' {
			continue
		}
		if i+4 >= len(raw) {
			return false
		}
		high, err := strconv.ParseUint(string(raw[i+1:i+5]), 16, 16)
		if err != nil {
			return false
		}
		i += 4
		if high >= 0xdc00 && high <= 0xdfff {
			return false
		}
		if high < 0xd800 || high > 0xdbff {
			continue
		}
		if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
			return false
		}
		low, err := strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
		if err != nil || low < 0xdc00 || low > 0xdfff {
			return false
		}
		i += 6
	}
	return true
}
func plcObject(raw json.RawMessage) (map[string]json.RawMessage, error) {
	if len(raw) == 0 || len(raw) > plcMaxJSON || !validPLCUnicode(raw) || hearth.CheckObjectJSON(raw, 8) != nil {
		return nil, hearth.ErrInvalid
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || fields == nil {
		return nil, hearth.ErrInvalid
	}
	return fields, nil
}
func parsePLCOperation(raw json.RawMessage) (plcOperation, error) {
	fields, err := plcObject(raw)
	if err != nil {
		return plcOperation{}, err
	}
	if len(fields) != 7 {
		return plcOperation{}, hearth.ErrInvalid
	}
	for _, name := range []string{"type", "rotationKeys", "alsoKnownAs", "verificationMethods", "services", "prev", "sig"} {
		if _, ok := fields[name]; !ok {
			return plcOperation{}, hearth.ErrInvalid
		}
	}
	var kind string
	if json.Unmarshal(fields["type"], &kind) != nil {
		return plcOperation{}, hearth.ErrInvalid
	}
	if kind != "plc_operation" {
		return plcOperation{}, ErrUnsupported
	}
	patch := map[string]json.RawMessage{}
	for _, name := range []string{"rotationKeys", "alsoKnownAs", "verificationMethods", "services"} {
		patch[name] = fields[name]
	}
	var op plcOperation
	if err = op.applyFields(patch); err != nil {
		return plcOperation{}, err
	}
	if !bytes.Equal(bytes.TrimSpace(fields["prev"]), []byte("null")) {
		if json.Unmarshal(fields["prev"], &op.Prev) != nil || !validPLCCID(op.Prev) {
			return plcOperation{}, hearth.ErrInvalid
		}
	}
	if json.Unmarshal(fields["sig"], &op.Sig) != nil {
		return plcOperation{}, hearth.ErrInvalid
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(op.Sig)
	if err != nil || len(signature) != 64 || base64.RawURLEncoding.EncodeToString(signature) != op.Sig {
		return plcOperation{}, hearth.ErrInvalid
	}
	return op, nil
}
func (op *plcOperation) applyFields(fields map[string]json.RawMessage) error {
	for name, raw := range fields {
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return hearth.ErrInvalid
		}
		switch name {
		case "rotationKeys":
			if json.Unmarshal(raw, &op.RotationKeys) != nil {
				return hearth.ErrInvalid
			}
		case "alsoKnownAs":
			if json.Unmarshal(raw, &op.AlsoKnownAs) != nil {
				return hearth.ErrInvalid
			}
		case "verificationMethods":
			if json.Unmarshal(raw, &op.VerificationMethods) != nil {
				return hearth.ErrInvalid
			}
		case "services":
			var parts map[string]map[string]json.RawMessage
			if json.Unmarshal(raw, &parts) != nil || parts == nil {
				return hearth.ErrInvalid
			}
			op.Services = make(map[string]plcEndpoint, len(parts))
			for id, fields := range parts {
				if len(fields) != 2 {
					return hearth.ErrInvalid
				}
				kind, foundType := fields["type"]
				endpoint, foundEndpoint := fields["endpoint"]
				if !foundType || !foundEndpoint {
					return hearth.ErrInvalid
				}
				var service plcEndpoint
				if json.Unmarshal(kind, &service.Type) != nil || json.Unmarshal(endpoint, &service.Endpoint) != nil {
					return hearth.ErrInvalid
				}
				op.Services[id] = service
			}
		default:
			return hearth.ErrInvalid
		}
	}
	return op.validate()
}
