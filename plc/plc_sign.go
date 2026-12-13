package plc

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	hearth "go.lumeweb.com/hearth/core"
	"maps"
	"slices"
	"time"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
)

type PLCActor interface {
	Current(context.Context) (hearth.Snapshot, error)
	Status(context.Context) (hearth.AccountPhase, error)
}
type PLCRotationSigner interface {
	PLCPublicKey(context.Context) (string, error)
	SignPLCBytes(context.Context, []byte) ([]byte, error)
}
type PLCOwnerPolicy interface {
	AuthorizeOwner(context.Context, hearth.Principal, syntax.DID) error
}

// Prepared submission independently guards an imported signed repository's
// accepted source pin; a local signer alone cannot bypass prepared hosting.
type PLCPreparedSubmission interface {
	AuthorizePreparedSubmission(context.Context, syntax.DID, hearth.Head) error
}

// An operator approves this exact unsigned candidate and predecessor, not an
// arbitrary future mutation or merely a confirmation token.
type PLCCandidate struct {
	did                syntax.DID
	prev, digest       cid.Cid
	operation, signing []byte
}

func (c PLCCandidate) DID() syntax.DID            { return c.did }
func (c PLCCandidate) Prev() cid.Cid              { return c.prev }
func (c PLCCandidate) CID() cid.Cid               { return c.digest }
func (c PLCCandidate) Operation() json.RawMessage { return bytes.Clone(c.operation) }
func (c PLCCandidate) SigningBytes() []byte       { return bytes.Clone(c.signing) }

type PLCConfirmation interface {
	RequestPLCConfirmation(context.Context, hearth.Principal, hearth.Snapshot) error
	ConsumePLCConfirmation(context.Context, hearth.Principal, hearth.Snapshot, string, PLCCandidate) error
}
type PLCAuthorityApproval interface {
	ApprovePLCAuthorityChange(context.Context, hearth.Principal, hearth.Snapshot, PLCCandidate) error
}
type PLCService struct {
	did         syntax.DID
	actor       PLCActor
	current     PLCCurrentReader
	rotation    PLCRotationSigner
	owner       PLCOwnerPolicy
	confirm     PLCConfirmation
	signTimeout time.Duration
}

func NewPLCService(did syntax.DID, actor PLCActor, current PLCCurrentReader, rotation PLCRotationSigner, owner PLCOwnerPolicy, confirm PLCConfirmation) (*PLCService, error) {
	return NewPLCServiceWithTimeout(did, actor, current, rotation, owner, confirm, 75*time.Second)
}
func NewPLCServiceWithTimeout(did syntax.DID, actor PLCActor, current PLCCurrentReader, rotation PLCRotationSigner, owner PLCOwnerPolicy, confirm PLCConfirmation, timeout time.Duration) (*PLCService, error) {
	if _, err := syntax.ParseDID(did.String()); err != nil {
		return nil, hearth.ErrInvalid
	}
	if did.Method() != "plc" {
		return nil, ErrUnsupported
	}
	if actor == nil || current == nil || rotation == nil || owner == nil || confirm == nil || timeout < time.Second || timeout > 90*time.Second {
		return nil, hearth.ErrInvalid
	}
	return &PLCService{did: did, actor: actor, current: current, rotation: rotation, owner: owner, confirm: confirm, signTimeout: timeout}, nil
}

// Preserve the actor snapshot's owned record map across operator callbacks.
func cloneSnapshot(snapshot hearth.Snapshot) hearth.Snapshot {
	next := snapshot
	next.Records = make(map[string]cid.Cid, len(snapshot.Records))
	maps.Copy(next.Records, snapshot.Records)
	return next
}

type plcObservation struct {
	snapshot hearth.Snapshot
	phase    hearth.AccountPhase
}

func plcObserveOwnerWith(ctx context.Context, p hearth.Principal, did syntax.DID, actor PLCActor, owner PLCOwnerPolicy, prepared PLCPreparedSubmission) (plcObservation, error) {
	if err := ctx.Err(); err != nil {
		return plcObservation{}, err
	}
	if p.Subject != did || p.Proof == "" {
		return plcObservation{}, hearth.ErrDenied
	}
	snapshot, err := actor.Current(ctx)
	if err != nil {
		return plcObservation{}, err
	}
	if snapshot.DID != did || !snapshot.Head.Commit.Defined() {
		return plcObservation{}, hearth.ErrInvalid
	}
	phase, err := actor.Status(ctx)
	if err != nil {
		return plcObservation{}, err
	}
	if prepared == nil {
		if phase != hearth.AccountActive && phase != hearth.AccountDeactivated {
			return plcObservation{}, hearth.ErrInvalid
		}
	} else if phase != hearth.AccountPrepared {
		return plcObservation{}, hearth.ErrDenied
	}
	if err = owner.AuthorizeOwner(ctx, p, did); err != nil {
		return plcObservation{}, err
	}
	if prepared != nil {
		if err = prepared.AuthorizePreparedSubmission(ctx, did, snapshot.Head); err != nil {
			return plcObservation{}, err
		}
	}
	return plcObservation{snapshot: cloneSnapshot(snapshot), phase: phase}, ctx.Err()
}
func plcRenewOwnerWith(ctx context.Context, p hearth.Principal, did syntax.DID, actor PLCActor, owner PLCOwnerPolicy, prepared PLCPreparedSubmission, observed plcObservation) error {
	current, err := plcObserveOwnerWith(ctx, p, did, actor, owner, prepared)
	if err != nil {
		return err
	}
	if current.snapshot.Head != observed.snapshot.Head || current.phase != observed.phase {
		return hearth.ErrConflict
	}
	return ctx.Err()
}
func (s *PLCService) observe(ctx context.Context, p hearth.Principal) (plcObservation, error) {
	return plcObserveOwnerWith(ctx, p, s.did, s.actor, s.owner, nil)
}
func (s *PLCService) renew(ctx context.Context, p hearth.Principal, prior plcObservation) error {
	return plcRenewOwnerWith(ctx, p, s.did, s.actor, s.owner, nil, prior)
}
func (s *PLCService) RequestPLCSignature(ctx context.Context, p hearth.Principal) error {
	if s == nil {
		return hearth.ErrInvalid
	}
	bounded, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	observed, err := s.observe(bounded, p)
	if err != nil {
		return err
	}
	if err = s.confirm.RequestPLCConfirmation(bounded, p, cloneSnapshot(observed.snapshot)); err != nil {
		return err
	}
	return s.renew(bounded, p, observed)
}
func parsePLCPatch(raw json.RawMessage) (map[string]json.RawMessage, string, error) {
	fields, err := plcObject(raw)
	if err != nil {
		return nil, "", err
	}
	var token string
	if json.Unmarshal(fields["token"], &token) != nil || !plcString(token, 1024) {
		return nil, "", hearth.ErrInvalid
	}
	delete(fields, "token")
	for name := range fields {
		switch name {
		case "rotationKeys", "alsoKnownAs", "verificationMethods", "services":
		default:
			return nil, "", hearth.ErrInvalid
		}
	}
	return fields, token, nil
}
func (s *PLCService) SignPLC(ctx context.Context, p hearth.Principal, raw json.RawMessage) (json.RawMessage, error) {
	if s == nil {
		return nil, hearth.ErrInvalid
	}
	bounded, cancel := context.WithTimeout(ctx, s.signTimeout)
	defer cancel()
	patch, token, err := parsePLCPatch(raw)
	if err != nil {
		return nil, err
	}
	observed, err := s.observe(bounded, p)
	if err != nil {
		return nil, err
	}
	op, previous, err := plcReadCurrent(bounded, s.did, s.current)
	if err != nil {
		return nil, err
	}
	originalKeys := slices.Clone(op.RotationKeys)
	if err = op.applyFields(patch); err != nil {
		return nil, err
	}
	op.Prev = previous.String()
	op.Sig = ""
	unsigned, err := op.cbor(false)
	if err != nil {
		return nil, err
	}
	digest, err := plcCID(unsigned)
	if err != nil {
		return nil, err
	}
	description, err := json.Marshal(op.wire(false))
	if err != nil || len(description) > plcMaxJSON-100 {
		return nil, hearth.ErrInvalid
	}
	candidate := PLCCandidate{did: s.did, prev: previous, digest: digest, operation: description, signing: unsigned}
	if len(op.RotationKeys) < len(originalKeys) || !slices.Equal(originalKeys, op.RotationKeys[:len(originalKeys)]) {
		approval, ok := s.owner.(PLCAuthorityApproval)
		if !ok {
			return nil, hearth.ErrDenied
		}
		if err = approval.ApprovePLCAuthorityChange(bounded, p, cloneSnapshot(observed.snapshot), candidate); err != nil {
			return nil, err
		}
	}
	rotationKey, err := s.rotation.PLCPublicKey(bounded)
	if err != nil {
		return nil, err
	}
	verifier, err := plcKey(rotationKey)
	if err != nil || !slices.Contains(originalKeys, rotationKey) {
		return nil, hearth.ErrDenied
	}
	if err = s.renew(bounded, p, observed); err != nil {
		return nil, err
	}
	_, currentID, err := plcReadCurrent(bounded, s.did, s.current)
	if err != nil {
		return nil, err
	}
	if !currentID.Equals(previous) {
		return nil, hearth.ErrConflict
	}
	if err = s.confirm.ConsumePLCConfirmation(bounded, p, cloneSnapshot(observed.snapshot), token, candidate); err != nil {
		return nil, err
	}
	if err = bounded.Err(); err != nil {
		return nil, err
	}
	signature, err := s.rotation.SignPLCBytes(bounded, bytes.Clone(unsigned))
	if err != nil {
		return nil, err
	}
	if len(signature) != 64 || verifier.HashAndVerify(unsigned, signature) != nil {
		return nil, hearth.ErrInvalid
	}
	latestKey, err := s.rotation.PLCPublicKey(bounded)
	if err != nil {
		return nil, err
	}
	if latestKey != rotationKey {
		return nil, hearth.ErrConflict
	}
	if err = s.renew(bounded, p, observed); err != nil {
		return nil, err
	}
	_, currentID, err = plcReadCurrent(bounded, s.did, s.current)
	if err != nil {
		return nil, err
	}
	if !currentID.Equals(previous) {
		return nil, hearth.ErrConflict
	}
	if err = s.renew(bounded, p, observed); err != nil {
		return nil, err
	}
	op.Sig = base64.RawURLEncoding.EncodeToString(bytes.Clone(signature))
	wire, err := json.Marshal(op.wire(true))
	if err != nil || len(wire) > plcMaxJSON {
		return nil, hearth.ErrInvalid
	}
	return wire, bounded.Err()
}
