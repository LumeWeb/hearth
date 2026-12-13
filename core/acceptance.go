package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"maps"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
)

// absoluteMaxRecords is a sanity bound for untrusted snapshot shape checks.
// Per-repository policy is Limits.MaxRecords.

var (
	ErrNotFound      = errors.New("actor not found")
	ErrConflict      = errors.New("accepted head changed")
	ErrInvalid       = errors.New("invalid repository input")
	ErrSchemaUnknown = errors.New("record schema unavailable")
	ErrDenied        = errors.New("authorization denied")
	ErrTooLarge      = errors.New("protocol size limit exceeded")
)

// Blocks must make acknowledged immutable bytes retrievable by CID before an
// accepted actor head can refer to them. Failed actor acceptance may leave
// unreachable bytes, not an accepted record or event.
type Blocks interface {
	Put(context.Context, cid.Cid, []byte) error
	Get(context.Context, cid.Cid) ([]byte, error)
}

type Head struct {
	Commit cid.Cid
	Data   cid.Cid
	Rev    syntax.TID
}

type Snapshot struct {
	DID     syntax.DID
	Head    Head
	Records map[string]cid.Cid
	// Delta marks Records as the net changes from the previous accepted head:
	// unchanged paths are omitted. Apply produces delta snapshots so a write
	// does not rebuild the whole index; Current and imported snapshots are full.
	Delta bool
}

func (s Snapshot) clone() Snapshot {
	next := s
	next.Records = make(map[string]cid.Cid, len(s.Records))
	maps.Copy(next.Records, s.Records)
	return next
}

// Intent is part of the accepted actor state, not a notification receipt.
// Previous, Since and PrevData identify its accepted predecessor.
type Intent struct {
	Commit     cid.Cid
	Previous   cid.Cid
	Since      syntax.TID `json:"since,omitempty"`
	PrevData   cid.Cid
	Operations []RecordChange
	CAR        []byte `json:"car,omitempty"`
	Sync       bool   `json:"sync,omitempty"`
}

func (i Intent) Clone() Intent {
	i.Operations = append([]RecordChange(nil), i.Operations...)
	i.CAR = bytes.Clone(i.CAR)
	return i
}

type RequestToken struct {
	ID   string
	Hash [32]byte
}

// Receipt retains the original accepted snapshot for an identical retry,
// even if later operations have changed the current head.
type Receipt struct {
	Token    RequestToken
	Snapshot Snapshot
}

// Authority must compare the expected head, actor phase and receipt collision
// and install the next snapshot, original receipt and event intent atomically.
// A failed reply may follow a successful commit; Accepted resolves that case.
type Authority interface {
	Current(context.Context) (Snapshot, error)
	Accepted(context.Context, string) (Receipt, error)
	Accept(context.Context, cid.Cid, Snapshot, Intent, RequestToken) error
}

// DeltaAuthority is optional. It accepts a Snapshot whose Records field is the
// net delta from CurrentHead, avoiding a full snapshot copy per write. An
// Authority without it continues to receive a full Snapshot from Apply.
type DeltaAuthority interface {
	AcceptDelta(context.Context, cid.Cid, Snapshot, Intent, RequestToken) error
}

// RecordCounter is optional. It lets an actor authority report the current
// record count in constant time so Apply can enforce the record limit without
// materialising the whole record map.
type RecordCounter interface {
	RecordCount(context.Context) (int, error)
}

func ValidateToken(token RequestToken) error {
	if token.ID == "" || len(token.ID) > 256 {
		return ErrInvalid
	}
	return nil
}

// ValidateAcceptance checks a proposed actor transition. An adapter must call
// this *inside* its conditional transaction; this cannot prove referenced
// immutable bytes exist or authenticate the repository signer. The context
// form honors cancellation during CAR verification; this wrapper exists for
// callers whose transaction APIs predate context propagation.
func ValidateAcceptance(before *Snapshot, expected cid.Cid, next Snapshot, intent Intent) error {
	return ValidateAcceptanceContext(context.Background(), before, expected, next, intent)
}

// DeltaBaseline supplies the parts of the previous record set that are not
// present in a head-only snapshot. Records normally contains every touched
// path that exists before the transition; Count is the total previous record
// count, or -1 when unknown.
type DeltaBaseline struct {
	Records map[string]cid.Cid
	Count   int
	// Digest is the RecordSetDigest of the previous full record set. When
	// HasDigest is true, the validator also rejects count-preserving changes
	// outside the operation paths.
	Digest    [32]byte
	HasDigest bool
}

// RecordDigest hashes one path/CID pair for the commutative record-set digest.
func RecordDigest(path string, id cid.Cid) [32]byte {
	h := sha256.New()
	h.Write([]byte(path))
	h.Write([]byte{0})
	h.Write([]byte(id.KeyString()))
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// RecordSetDigest combines per-record hashes with XOR, so adding or removing
// one record updates the digest in constant time.
func RecordSetDigest(records map[string]cid.Cid) [32]byte {
	var out [32]byte
	for path, id := range records {
		digest := RecordDigest(path, id)
		for i := range out {
			out[i] ^= digest[i]
		}
	}
	return out
}

// ValidateAcceptanceDelta validates a transition produced by a trusted
// repository without crawling the unchanged record set. It verifies the head,
// every operation path, and the next values for those paths. When before
// carries records, or a baseline is supplied, it also checks Before values and
// the resulting record count. The caller must already trust that next is the
// exact snapshot produced from operations; use ValidateAcceptanceContext for
// snapshots received from an untrusted source.
func ValidateAcceptanceDelta(before *Snapshot, expected cid.Cid, next Snapshot, intent Intent) error {
	return ValidateAcceptanceDeltaContext(context.Background(), before, expected, next, intent)
}

// ValidateAcceptanceDeltaWithBaseline is ValidateAcceptanceDelta with a
// head-only before snapshot and explicit previous-record evidence.
func ValidateAcceptanceDeltaWithBaseline(before *Snapshot, expected cid.Cid, next Snapshot, intent Intent, baseline DeltaBaseline) error {
	return ValidateAcceptanceDeltaWithBaselineContext(context.Background(), before, expected, next, intent, baseline)
}

// ValidateAcceptanceDeltaWithBaselineContext is the cancellation-aware form.
func ValidateAcceptanceDeltaWithBaselineContext(ctx context.Context, before *Snapshot, expected cid.Cid, next Snapshot, intent Intent, baseline DeltaBaseline) error {
	if before != nil && before.Records != nil {
		baseline.Records = before.Records
		baseline.Count = len(before.Records)
	}
	return validateAcceptanceDelta(ctx, before, expected, next, intent, &baseline)
}

// ValidateAcceptanceDeltaContext validates using before.Records when present.
func ValidateAcceptanceDeltaContext(ctx context.Context, before *Snapshot, expected cid.Cid, next Snapshot, intent Intent) error {
	var baseline *DeltaBaseline
	if before != nil && before.Records != nil {
		baseline = &DeltaBaseline{Records: before.Records, Count: len(before.Records)}
	}
	return validateAcceptanceDelta(ctx, before, expected, next, intent, baseline)
}

func validateAcceptanceDelta(ctx context.Context, before *Snapshot, expected cid.Cid, next Snapshot, intent Intent, baseline *DeltaBaseline) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !validHeadShape(next) || !intent.Commit.Equals(next.Head.Commit) || len(intent.Operations) > 200 || len(intent.CAR) > maxEventFrameBytes {
		return ErrInvalid
	}
	if len(intent.CAR) != 0 {
		if err := verifyEventCAR(ctx, next, intent); err != nil {
			return err
		}
	}
	if before == nil {
		if expected.Defined() || intent.Previous.Defined() || intent.Since != "" || intent.PrevData.Defined() || len(intent.Operations) != 0 || len(next.Records) != 0 {
			return ErrConflict
		}
		return ctx.Err()
	}
	if !validHeadShape(*before) {
		return ErrInvalid
	}
	if !expected.Equals(before.Head.Commit) || !intent.Previous.Equals(expected) || next.DID != before.DID || next.Head.Rev <= before.Head.Rev || intent.Since != before.Head.Rev || !intent.PrevData.Equals(before.Head.Data) {
		return ErrConflict
	}
	creates, deletes := 0, 0
	for index, change := range intent.Operations {
		if _, _, err := syntax.ParseRepoPath(change.Path); err != nil || index > 0 && intent.Operations[index-1].Path >= change.Path {
			return ErrInvalid
		}
		if !change.Before.Defined() && !change.After.Defined() {
			return ErrConflict
		}
		if !change.Before.Defined() && change.After.Defined() {
			creates++
		}
		if change.Before.Defined() && !change.After.Defined() {
			deletes++
		}
		if baseline != nil && baseline.Records != nil {
			actual, exists := baseline.Records[change.Path]
			if change.Before.Defined() {
				if !exists || !actual.Equals(change.Before) {
					return ErrConflict
				}
			} else if exists {
				return ErrConflict
			}
		}
		actual, exists := next.Records[change.Path]
		if change.After.Defined() {
			if !exists || !actual.Equals(change.After) {
				return ErrConflict
			}
		} else if exists {
			return ErrConflict
		}
	}
	if next.Delta {
		// A delta may not smuggle in paths that the reported operations did not
		// change. This check is O(writes); full snapshots legitimately contain
		// untouched paths and are checked by the digest/count branch instead.
		if len(next.Records) > len(intent.Operations) {
			return ErrConflict
		}
		for path := range next.Records {
			found := false
			for _, change := range intent.Operations {
				if change.Path == path {
					found = true
					break
				}
			}
			if !found {
				return ErrConflict
			}
		}
	}
	if baseline != nil && baseline.Count >= 0 && !next.Delta && len(next.Records) != baseline.Count+creates-deletes {
		return ErrConflict
	}
	if baseline != nil && baseline.HasDigest {
		expected := baseline.Digest
		for _, change := range intent.Operations {
			if change.Before.Defined() {
				one := RecordDigest(change.Path, change.Before)
				for i := range expected {
					expected[i] ^= one[i]
				}
			}
			if change.After.Defined() {
				one := RecordDigest(change.Path, change.After)
				for i := range expected {
					expected[i] ^= one[i]
				}
			}
		}
		// A delta already matched every changed path above; its digest is
		// exactly the baseline digest updated by the reported operations. Avoid
		// hashing the whole record set on every Apply.
		if !next.Delta {
			if digest := RecordSetDigest(next.Records); digest != expected {
				return ErrConflict
			}
		}
	}
	return ctx.Err()
}

// ValidateAcceptanceContext is ValidateAcceptance with cancellation.
func ValidateAcceptanceContext(ctx context.Context, before *Snapshot, expected cid.Cid, next Snapshot, intent Intent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if next.Delta {
		return validateAcceptanceDelta(ctx, before, expected, next, intent, nil)
	}
	if !validSnapshotShape(next) || !intent.Commit.Equals(next.Head.Commit) || len(intent.Operations) > 200 || len(intent.CAR) > maxEventFrameBytes {
		return ErrInvalid
	}
	if len(intent.CAR) != 0 {
		if err := verifyEventCAR(ctx, next, intent); err != nil {
			return err
		}
	}
	if before == nil {
		if expected.Defined() || intent.Previous.Defined() || intent.Since != "" || intent.PrevData.Defined() || len(intent.Operations) != 0 || len(next.Records) != 0 {
			return ErrConflict
		}
		return nil
	}
	if !validSnapshotShape(*before) {
		return ErrInvalid
	}
	if !expected.Equals(before.Head.Commit) || !intent.Previous.Equals(expected) || next.DID != before.DID || next.Head.Rev <= before.Head.Rev || intent.Since != before.Head.Rev || !intent.PrevData.Equals(before.Head.Data) {
		return ErrConflict
	}
	changes := recordChanges(before.Records, next.Records)
	if len(changes) != len(intent.Operations) {
		return ErrConflict
	}
	for i, change := range changes {
		if intent.Operations[i] != change {
			return ErrConflict
		}
	}
	return nil
}

// validHeadShape checks constant-time snapshot invariants. It deliberately
// does not inspect every record path; callers that read one path prove that
// path from the signed MST root.
func validHeadShape(s Snapshot) bool {
	if _, err := syntax.ParseDID(s.DID.String()); err != nil {
		return false
	}
	if _, err := syntax.ParseTID(s.Head.Rev.String()); err != nil {
		return false
	}
	return s.Head.Commit.Defined() && s.Head.Data.Defined() && len(s.Records) <= absoluteMaxRecords
}

func validSnapshotShape(s Snapshot) bool {
	if _, err := syntax.ParseDID(s.DID.String()); err != nil {
		return false
	}
	if _, err := syntax.ParseTID(s.Head.Rev.String()); err != nil || !s.Head.Commit.Defined() || !s.Head.Data.Defined() || len(s.Records) > absoluteMaxRecords {
		return false
	}
	for path, id := range s.Records {
		if _, _, err := syntax.ParseRepoPath(path); err != nil || !id.Defined() {
			return false
		}
	}
	return true
}

// BlockHaver and BlockDeleter are optional. When both are supplied, staging a
// failed mutation can remove blocks that did not exist before the attempt.
type BlockHaver interface {
	Has(context.Context, cid.Cid) (bool, error)
}

type BlockDeleter interface {
	Delete(context.Context, cid.Cid) error
}
