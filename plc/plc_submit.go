package plc

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	hearth "go.lumeweb.com/hearth/core"
	"net"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
)

// Operator-supplied target rotation keys represent independent custody, not
// repository keys or self-asserted operation fields.
type PLCSubmitTarget struct {
	DID          syntax.DID
	Handle       syntax.Handle
	Endpoint     string
	RotationKeys []string
}
type PLCRepositoryKey interface {
	VerifiedSigningKey(context.Context) (syntax.DID, string, hearth.Head, error)
}
type PLCSubmitEvidence interface {
	PLCCurrentReader
	PreviousPLC(context.Context, syntax.DID, cid.Cid) (PLCCurrent, error)
}
type PLCPublication struct {
	did       syntax.DID
	id        cid.Cid
	operation []byte
}

func (p PLCPublication) DID() syntax.DID            { return p.did }
func (p PLCPublication) CID() cid.Cid               { return p.id }
func (p PLCPublication) Operation() json.RawMessage { return bytes.Clone(p.operation) }

type PLCPublisher interface {
	PublishPLC(context.Context, PLCPublication) error
}
type PLCSubmitObservation struct {
	DID syntax.DID
	CID cid.Cid
}
type PLCSubmitService struct {
	target    PLCSubmitTarget
	actor     PLCActor
	repo      PLCRepositoryKey
	evidence  PLCSubmitEvidence
	publisher PLCPublisher
	owner     PLCOwnerPolicy
	prepared  PLCPreparedSubmission
}

func NewPLCSubmitService(target PLCSubmitTarget, actor PLCActor, repo PLCRepositoryKey, evidence PLCSubmitEvidence, publisher PLCPublisher, owner PLCOwnerPolicy) (*PLCSubmitService, error) {
	if _, err := syntax.ParseDID(target.DID.String()); err != nil {
		return nil, hearth.ErrInvalid
	}
	if target.DID.Method() != "plc" {
		return nil, ErrUnsupported
	}
	handle, err := syntax.ParseHandle(target.Handle.String())
	if err != nil || !handle.AllowedTLD() || handle.Normalize() != target.Handle {
		return nil, hearth.ErrInvalid
	}
	parsed, err := url.Parse(target.Endpoint)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Opaque != "" || parsed.String() != target.Endpoint || net.ParseIP(parsed.Hostname()) != nil || parsed.Hostname() == "localhost" || strings.HasSuffix(parsed.Hostname(), ".localhost") || strings.HasSuffix(parsed.Hostname(), ".test") {
		return nil, hearth.ErrInvalid
	}
	publicHost, err := syntax.ParseHandle(parsed.Hostname())
	if err != nil || !publicHost.AllowedTLD() {
		return nil, hearth.ErrInvalid
	}
	if len(target.RotationKeys) < 1 || len(target.RotationKeys) > 5 || actor == nil || repo == nil || evidence == nil || publisher == nil || owner == nil {
		return nil, hearth.ErrInvalid
	}
	seen := map[string]bool{}
	for _, key := range target.RotationKeys {
		if _, err = plcKey(key); err != nil || seen[key] {
			return nil, hearth.ErrInvalid
		}
		seen[key] = true
	}
	target.RotationKeys = slices.Clone(target.RotationKeys)
	return &PLCSubmitService{target: target, actor: actor, repo: repo, evidence: evidence, publisher: publisher, owner: owner}, nil
}
func NewPreparedPLCSubmitService(target PLCSubmitTarget, actor PLCActor, repo PLCRepositoryKey, evidence PLCSubmitEvidence, publisher PLCPublisher, owner PLCOwnerPolicy, prepared PLCPreparedSubmission) (*PLCSubmitService, error) {
	if prepared == nil {
		return nil, hearth.ErrInvalid
	}
	service, err := NewPLCSubmitService(target, actor, repo, evidence, publisher, owner)
	if err != nil {
		return nil, err
	}
	service.prepared = prepared
	return service, nil
}
func (s *PLCSubmitService) observe(ctx context.Context, p hearth.Principal) (plcObservation, error) {
	return plcObserveOwnerWith(ctx, p, s.target.DID, s.actor, s.owner, s.prepared)
}
func (s *PLCSubmitService) localKey(ctx context.Context, observed plcObservation) (string, error) {
	did, key, head, err := s.repo.VerifiedSigningKey(ctx)
	if err != nil {
		return "", err
	}
	if did != s.target.DID || head != observed.snapshot.Head {
		return "", hearth.ErrConflict
	}
	if _, err = plcKey(key); err != nil {
		return "", hearth.ErrInvalid
	}
	return key, ctx.Err()
}
func (s *PLCSubmitService) renew(ctx context.Context, p hearth.Principal, observed plcObservation, key string) error {
	if err := plcRenewOwnerWith(ctx, p, s.target.DID, s.actor, s.owner, s.prepared, observed); err != nil {
		return err
	}
	current, err := s.localKey(ctx, observed)
	if err != nil {
		return err
	}
	if current != key {
		return hearth.ErrConflict
	}
	return plcRenewOwnerWith(ctx, p, s.target.DID, s.actor, s.owner, s.prepared, observed)
}
func (s *PLCSubmitService) destination(op plcOperation, key string) bool {
	return op.VerificationMethods["atproto"] == key && op.Services["atproto_pds"] == (plcEndpoint{Type: "AtprotoPersonalDataServer", Endpoint: s.target.Endpoint}) && len(op.AlsoKnownAs) > 0 && op.AlsoKnownAs[0] == "at://"+s.target.Handle.String() && plcContainsAuthority(s.target.RotationKeys, op.RotationKeys)
}
func plcContainsAuthority(expected, actual []string) bool {
	next := 0
	for _, key := range actual {
		if next < len(expected) && expected[next] == key {
			next++
		}
	}
	return next == len(expected)
}

// A lost publish reply may mean success. Reread authenticated current and
// predecessor evidence in this call; never schedule detached retries or claim
// a transaction spanning the actor authority and external PLC directory.
func (s *PLCSubmitService) SubmitPLC(ctx context.Context, p hearth.Principal, raw json.RawMessage) (PLCSubmitObservation, error) {
	fail := PLCSubmitObservation{}
	if s == nil {
		return fail, hearth.ErrInvalid
	}
	bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	observed, err := s.observe(bounded, p)
	if err != nil {
		return fail, err
	}
	op, err := parsePLCOperation(raw)
	if err != nil {
		return fail, err
	}
	if op.Prev == "" {
		return fail, hearth.ErrInvalid
	}
	signedBlock, err := op.cbor(true)
	if err != nil {
		return fail, err
	}
	operationID, err := plcCID(signedBlock)
	if err != nil {
		return fail, err
	}
	wire, err := json.Marshal(op.wire(true))
	if err != nil || len(wire) > plcMaxJSON {
		return fail, hearth.ErrInvalid
	}
	key, err := s.localKey(bounded, observed)
	if err != nil {
		return fail, err
	}
	if !s.destination(op, key) {
		return fail, hearth.ErrDenied
	}
	current, currentID, err := plcReadCurrent(bounded, s.target.DID, s.evidence)
	if err != nil {
		return fail, err
	}
	previous, err := cid.Decode(op.Prev)
	if err != nil {
		return fail, hearth.ErrInvalid
	}
	retry := currentID.Equals(operationID)
	var before plcOperation
	switch {
	case currentID.Equals(previous):
		before = current
	case retry:
		selected, err := s.evidence.PreviousPLC(bounded, s.target.DID, previous)
		if err != nil {
			return fail, err
		}
		var id cid.Cid
		before, id, err = verifyPLCCurrent(selected, s.target.DID)
		if err != nil {
			return fail, err
		}
		if !id.Equals(previous) {
			return fail, hearth.ErrConflict
		}
	default:
		return fail, hearth.ErrConflict
	}
	unsigned, err := op.cbor(false)
	if err != nil {
		return fail, err
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(op.Sig)
	if err != nil {
		return fail, hearth.ErrInvalid
	}
	authorized := false
	for _, rawKey := range before.RotationKeys {
		pub, err := plcKey(rawKey)
		if err == nil && pub.HashAndVerify(unsigned, signature) == nil {
			authorized = true
			break
		}
	}
	if !authorized {
		return fail, hearth.ErrDenied
	}
	if len(op.RotationKeys) < len(before.RotationKeys) || !slices.Equal(before.RotationKeys, op.RotationKeys[:len(before.RotationKeys)]) {
		approval, ok := s.owner.(PLCAuthorityApproval)
		if !ok {
			return fail, hearth.ErrDenied
		}
		digest, err := plcCID(unsigned)
		if err != nil {
			return fail, err
		}
		description, err := json.Marshal(op.wire(false))
		if err != nil {
			return fail, err
		}
		if err = approval.ApprovePLCAuthorityChange(bounded, p, cloneSnapshot(observed.snapshot), PLCCandidate{did: s.target.DID, prev: previous, digest: digest, operation: description, signing: unsigned}); err != nil {
			return fail, err
		}
	}
	if err = s.renew(bounded, p, observed, key); err != nil {
		return fail, err
	}
	current, currentID, err = plcReadCurrent(bounded, s.target.DID, s.evidence)
	if err != nil {
		return fail, err
	}
	if err = s.renew(bounded, p, observed, key); err != nil {
		return fail, err
	}
	if currentID.Equals(operationID) {
		if !s.destination(current, key) {
			return fail, hearth.ErrDenied
		}
		return PLCSubmitObservation{DID: s.target.DID, CID: operationID}, bounded.Err()
	}
	if retry || !currentID.Equals(previous) {
		return fail, hearth.ErrConflict
	}
	sendErr := s.publisher.PublishPLC(bounded, PLCPublication{did: s.target.DID, id: operationID, operation: bytes.Clone(wire)})
	if err = bounded.Err(); err != nil {
		return fail, err
	}
	current, currentID, err = plcReadCurrent(bounded, s.target.DID, s.evidence)
	if err != nil {
		return fail, err
	}
	if err = s.renew(bounded, p, observed, key); err != nil {
		return fail, err
	}
	if !currentID.Equals(operationID) {
		if sendErr != nil {
			return fail, sendErr
		}
		return fail, hearth.ErrConflict
	}
	if !s.destination(current, key) {
		return fail, hearth.ErrDenied
	}
	return PLCSubmitObservation{DID: s.target.DID, CID: operationID}, bounded.Err()
}
