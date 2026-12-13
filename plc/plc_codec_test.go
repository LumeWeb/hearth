package plc

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	hearth "go.lumeweb.com/hearth/core"
	"testing"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
)

func TestPLCOperationCIDPreservesCompleteSignedModernAndLegacyShape(t *testing.T) {
	rotation, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	public, err := rotation.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	modern := plcOperation{RotationKeys: []string{public.DIDKey()}, AlsoKnownAs: []string{"at://alice.example.com"}, VerificationMethods: map[string]string{"atproto": public.DIDKey()}, Services: map[string]plcEndpoint{"atproto_pds": {Type: "AtprotoPersonalDataServer", Endpoint: "https://pds.example.com"}}}
	unsigned, err := modern.cbor(false)
	if err != nil {
		t.Fatal(err)
	}
	signature, err := rotation.HashAndSign(unsigned)
	if err != nil {
		t.Fatal(err)
	}
	modern.Sig = base64.RawURLEncoding.EncodeToString(signature)
	raw, err := json.Marshal(modern.wire(true))
	if err != nil {
		t.Fatal(err)
	}
	id, err := PLCOperationCID(raw)
	if err != nil || !id.Defined() {
		t.Fatalf("modern signed CID: %s %v", id, err)
	}
	parsed, err := parsePLCOperation(raw)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Sig != modern.Sig || parsed.Services["atproto_pds"] != modern.Services["atproto_pds"] {
		t.Fatalf("modern operation modified: %+v", parsed)
	}
	signed, err := modern.cbor(true)
	if err != nil {
		t.Fatal(err)
	}
	expected, err := plcCID(signed)
	if err != nil || !id.Equals(expected) {
		t.Fatalf("CID did not hash exact signed CBOR: %s %s %v", id, expected, err)
	}
	if _, err = PLCOperationCID(append(bytes.Clone(raw), []byte(`{"type":"create"}`)...)); !errors.Is(err, hearth.ErrInvalid) {
		t.Fatalf("trailing object: %v", err)
	}
	duplicate := bytes.Replace(raw, []byte(`"prev":null`), []byte(`"prev":null,"prev":null`), 1)
	if _, err = PLCOperationCID(duplicate); !errors.Is(err, hearth.ErrInvalid) {
		t.Fatalf("duplicate PLC field: %v", err)
	}
	recovery, err := atcrypto.GeneratePrivateKeyK256()
	if err != nil {
		t.Fatal(err)
	}
	recoveryPublic, err := recovery.PublicKey()
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := json.Marshal(map[string]any{"type": "create", "signingKey": public.DIDKey(), "recoveryKey": recoveryPublic.DIDKey(), "handle": "alice.example.com", "service": "pds.example.com", "prev": nil, "sig": modern.Sig})
	if err != nil {
		t.Fatal(err)
	}
	legacyID, err := PLCOperationCID(legacy)
	if err != nil || legacyID.Equals(id) {
		t.Fatalf("legacy signed operation lost original shape: %s %v", legacyID, err)
	}
	keys, err := PLCRotationKeys(legacy)
	if err != nil || len(keys) != 2 || keys[0] != recoveryPublic.DIDKey() || keys[1] != public.DIDKey() {
		t.Fatalf("legacy rotation authority: %v %v", keys, err)
	}
}
