package core

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"math"
	"reflect"
	"time"

	"github.com/bluesky-social/indigo/atproto/atcrypto"
	indigorepo "github.com/bluesky-social/indigo/atproto/repo"
	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
)

// ExpectedHead is the destination's previously accepted head; the source
// commit always comes from the independently authenticated bounded CAR.
type ImportInput struct {
	ID            string
	ExpectedHead  cid.Cid
	ContentLength int64
	CAR           io.Reader
}
type ImportReceipt struct {
	Token        RequestToken
	Snapshot     Snapshot
	Source       Head
	SourceKey    string
	WireHash     [32]byte
	SourceCommit []byte
}

func (r ImportReceipt) Clone() ImportReceipt {
	r.Snapshot = r.Snapshot.clone()
	r.SourceCommit = bytes.Clone(r.SourceCommit)
	return r
}
func (r ImportReceipt) Validate() error {
	if ValidateToken(r.Token) != nil || !validSnapshotShape(r.Snapshot) || !validImportCID(r.Source.Commit, false) || !validImportCID(r.Source.Data, false) || r.Snapshot.Head.Rev <= r.Source.Rev || !r.Snapshot.Head.Data.Equals(r.Source.Data) {
		return ErrInvalid
	}
	if _, err := syntax.ParseTID(r.Source.Rev.String()); err != nil {
		return ErrInvalid
	}
	key, err := atcrypto.ParsePublicDIDKey(r.SourceKey)
	if err != nil || key.DIDKey() != r.SourceKey {
		return ErrInvalid
	}
	actual, err := r.Source.Commit.Prefix().Sum(r.SourceCommit)
	if err != nil || !actual.Equals(r.Source.Commit) {
		return ErrInvalid
	}
	var signed indigorepo.Commit
	reader := bytes.NewReader(r.SourceCommit)
	if err = signed.UnmarshalCBOR(reader); err != nil || reader.Len() != 0 || signed.VerifyStructure() != nil || signed.DID != r.Snapshot.DID.String() || signed.Rev != r.Source.Rev.String() || !signed.Data.Equals(r.Source.Data) || signed.VerifySignature(key) != nil {
		return ErrInvalid
	}
	return nil
}

type ImportAuthorizer interface {
	AuthorizeImport(context.Context, Principal, syntax.DID) error
}
type ImportSourceTrust interface {
	SourceKey(context.Context, Principal, syntax.DID, Head, []byte) (atcrypto.PublicKey, error)
}

// The SAME authority as Repository.Authority must implement ImportAcceptor.
// Its conditional transaction guards actor phase, head, receipt and intent.
type ImportAcceptor interface {
	AcceptedImport(context.Context, string) (ImportReceipt, error)
	CommitImport(context.Context, PreparedImport) (ImportReceipt, error)
}
type importCandidate struct {
	before, next   Snapshot
	intent         Intent
	receipt        ImportReceipt
	destinationKey string
}
type PreparedImport struct{ data *importCandidate }

func (p PreparedImport) Valid() bool { return p.data != nil }
func (p PreparedImport) Expected() Snapshot {
	if !p.Valid() {
		return Snapshot{}
	}
	return p.data.before.clone()
}
func (p PreparedImport) Snapshot() Snapshot {
	if !p.Valid() {
		return Snapshot{}
	}
	return p.data.next.clone()
}
func (p PreparedImport) Intent() Intent {
	if !p.Valid() {
		return Intent{}
	}
	return p.data.intent.Clone()
}
func (p PreparedImport) Receipt() ImportReceipt {
	if !p.Valid() {
		return ImportReceipt{}
	}
	return p.data.receipt.Clone()
}
func (p PreparedImport) DestinationKey() string {
	if !p.Valid() {
		return ""
	}
	return p.data.destinationKey
}

// ValidateImportAcceptance is intended to run under the actor's transaction;
// it does not certify public DID control or replace the owner's live grant.
// The context form honors cancellation during CAR verification; this wrapper
// exists for callers whose transaction APIs predate context propagation.
func ValidateImportAcceptance(current Snapshot, p PreparedImport) error {
	return ValidateImportAcceptanceContext(context.Background(), current, p)
}

// ValidateImportAcceptanceContext is ValidateImportAcceptance with cancellation.
func ValidateImportAcceptanceContext(ctx context.Context, current Snapshot, p PreparedImport) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if !p.Valid() {
		return ErrInvalid
	}
	c := p.data
	if current.DID != c.before.DID || current.Head != c.before.Head || !reflect.DeepEqual(current.Records, c.before.Records) {
		return ErrConflict
	}
	if c.receipt.Validate() != nil || !validSnapshotShape(c.next) || c.next.DID != current.DID || c.next.Head.Rev <= current.Head.Rev || !c.next.Head.Data.Equals(c.receipt.Source.Data) || len(c.next.Records) > importMaxRecords || len(c.intent.Operations) != 0 || !c.intent.Sync || len(c.intent.CAR) == 0 || len(c.intent.CAR) > maxEventFrameBytes || c.destinationKey == "" || c.destinationKey == c.receipt.SourceKey {
		return ErrInvalid
	}
	if !c.next.Head.Commit.Equals(c.intent.Commit) || !c.intent.Previous.Equals(current.Head.Commit) || c.intent.Since != current.Head.Rev || !c.intent.PrevData.Equals(current.Head.Data) || c.receipt.Snapshot.Head != c.next.Head || c.receipt.Snapshot.DID != c.next.DID || !reflect.DeepEqual(c.receipt.Snapshot.Records, c.next.Records) {
		return ErrInvalid
	}
	return verifyEventCAR(ctx, c.next, c.intent)
}

type ImportService struct {
	repo   *Repository
	policy ImportAuthorizer
	trust  ImportSourceTrust
	accept ImportAcceptor
}

func NewImportService(repo *Repository, policy ImportAuthorizer, trust ImportSourceTrust) (*ImportService, error) {
	if repo == nil || repo.blocks == nil || repo.authority == nil || repo.signer == nil || policy == nil || trust == nil {
		return nil, ErrInvalid
	}
	actor, ok := repo.authority.(ImportAcceptor)
	if !ok {
		return nil, ErrInvalid
	}
	return &ImportService{repo: repo, policy: policy, trust: trust, accept: actor}, nil
}
func (s *ImportService) Import(ctx context.Context, p Principal, in ImportInput) (ImportReceipt, error) {
	if err := ctx.Err(); err != nil {
		return ImportReceipt{}, err
	}
	if s == nil || s.repo == nil {
		return ImportReceipt{}, ErrInvalid
	}
	s.repo.blockMu.Lock()
	defer s.repo.blockMu.Unlock()
	if in.ID == "" || len(in.ID) > 256 || !in.ExpectedHead.Defined() || in.CAR == nil || in.ContentLength == 0 || in.ContentLength < -1 {
		return ImportReceipt{}, ErrInvalid
	}
	if p.Subject != s.repo.did || p.Proof == "" {
		return ImportReceipt{}, ErrDenied
	}
	before, err := s.repo.currentSigned(ctx)
	if err != nil {
		return ImportReceipt{}, err
	}
	if err = s.policy.AuthorizeImport(ctx, p, s.repo.did); err != nil {
		return ImportReceipt{}, err
	}
	source, err := validateImportSource(ctx, importSourceInput{DID: s.repo.did, CAR: in.CAR, ContentLength: in.ContentLength, Trust: func(ctx context.Context, head Head, raw []byte) (atcrypto.PublicKey, error) {
		return s.trust.SourceKey(ctx, p, s.repo.did, head, raw)
	}}, s.repo.blocks, s.repo.maxImportBytes())
	if err != nil {
		return ImportReceipt{}, err
	}
	tokenBytes, err := json.Marshal(struct {
		DID      syntax.DID
		Expected cid.Cid
		Source   Head
		Wire     [32]byte
	}{s.repo.did, in.ExpectedHead, source.Head, source.WireHash})
	if err != nil {
		return ImportReceipt{}, err
	}
	token := RequestToken{ID: in.ID, Hash: sha256.Sum256(tokenBytes)}
	prior, err := s.accept.AcceptedImport(ctx, in.ID)
	if err == nil {
		if prior.Validate() != nil {
			return ImportReceipt{}, ErrInvalid
		}
		if prior.Token != token || prior.Snapshot.DID != s.repo.did || prior.Source != source.Head || prior.SourceKey != source.Key.DIDKey() || prior.WireHash != source.WireHash || !bytes.Equal(prior.SourceCommit, source.Commit) {
			return ImportReceipt{}, ErrConflict
		}
		if prior.Snapshot.DID != s.repo.did || !validSnapshotShape(prior.Snapshot) {
			return ImportReceipt{}, ErrConflict
		}
		if _, _, err = s.repo.verifiedCommit(ctx, prior.Snapshot); err != nil {
			return ImportReceipt{}, err
		}
		if err = s.policy.AuthorizeImport(ctx, p, s.repo.did); err != nil {
			return ImportReceipt{}, err
		}
		return prior.Clone(), ctx.Err()
	}
	if !errors.Is(err, ErrNotFound) {
		return ImportReceipt{}, err
	}
	if len(source.Records) > s.repo.maxRecords() {
		return ImportReceipt{}, ErrTooLarge
	}
	if !before.Head.Commit.Equals(in.ExpectedHead) {
		return ImportReceipt{}, ErrConflict
	}
	floor := max(before.Head.Rev.Integer(), source.Head.Rev.Integer())
	if floor == math.MaxUint64 {
		return ImportReceipt{}, ErrInvalid
	}
	head, commit, err := s.repo.sign(ctx, source.Head.Data, syntax.NewTIDFromInteger(floor+1))
	if err != nil {
		return ImportReceipt{}, err
	}
	tracker := &staging{repo: s.repo}
	committed := false
	defer func() {
		if !committed {
			tracker.cleanup(context.WithoutCancel(ctx))
		}
	}()
	for id, raw := range source.Blocks {
		if err = tracker.put(ctx, id, raw); err != nil {
			return ImportReceipt{}, err
		}
	}
	if err = tracker.put(ctx, head.Commit, commit); err != nil {
		return ImportReceipt{}, err
	}
	if err = ctx.Err(); err != nil {
		return ImportReceipt{}, err
	}
	next := Snapshot{DID: s.repo.did, Head: head, Records: make(map[string]cid.Cid, len(source.Records))}
	maps.Copy(next.Records, source.Records)
	intent := Intent{Commit: head.Commit, Previous: before.Head.Commit, Since: before.Head.Rev, PrevData: before.Head.Data, Sync: true}
	intent.CAR, _, err = s.repo.eventCARFrom(ctx, next, intent, tracker)
	if err != nil {
		return ImportReceipt{}, err
	}
	worst := time.Date(9999, time.December, 31, 23, 59, 59, 999999999, time.UTC)
	if _, err = encodeEventFrame(ctx, QueuedIntent{DID: next.DID, Sequence: 9007199254740991, Intent: intent}, next, worst); err != nil {
		return ImportReceipt{}, err
	}
	pub, err := s.repo.signer.PublicKey(ctx)
	if err != nil {
		return ImportReceipt{}, err
	}
	if pub == nil || pub.DIDKey() == source.Key.DIDKey() {
		return ImportReceipt{}, ErrDenied
	}
	var signed indigorepo.Commit
	if err = signed.UnmarshalCBOR(bytes.NewReader(commit)); err != nil || signed.VerifyStructure() != nil || signed.VerifySignature(pub) != nil {
		return ImportReceipt{}, ErrInvalid
	}
	receipt := ImportReceipt{Token: token, Snapshot: next.clone(), Source: source.Head, SourceKey: source.Key.DIDKey(), WireHash: source.WireHash, SourceCommit: bytes.Clone(source.Commit)}
	candidate := PreparedImport{data: &importCandidate{before: before.clone(), next: next.clone(), intent: intent.Clone(), receipt: receipt.Clone(), destinationKey: pub.DIDKey()}}
	live, err := s.trust.SourceKey(ctx, p, s.repo.did, source.Head, bytes.Clone(source.Commit))
	if err != nil {
		return ImportReceipt{}, err
	}
	if live == nil || !live.Equal(source.Key) {
		return ImportReceipt{}, ErrDenied
	}
	if err = s.policy.AuthorizeImport(ctx, p, s.repo.did); err != nil {
		return ImportReceipt{}, err
	}
	if err = ctx.Err(); err != nil {
		return ImportReceipt{}, err
	}
	accepted, err := s.accept.CommitImport(ctx, candidate)
	if err != nil {
		stored, lookupErr := s.accept.AcceptedImport(context.WithoutCancel(ctx), in.ID)
		if lookupErr == nil {
			committed = true
			if stored.Validate() != nil {
				s.repo.invalidateSelection()
				if flushErr := tracker.flush(context.WithoutCancel(ctx)); flushErr != nil {
					return ImportReceipt{}, flushErr
				}
			} else if flushErr := tracker.flush(context.WithoutCancel(ctx)); flushErr == nil {
				if index, buildErr := s.repo.buildBlobIndex(context.WithoutCancel(ctx), stored.Snapshot); buildErr == nil {
					s.repo.storeBlobIndex(stored.Snapshot.Head.Commit, stored.Snapshot.Head.Rev.Integer(), index)
				}
				s.repo.setSelectionCIDs(stored.Snapshot, nil, source.Nodes)
			}
		} else if !errors.Is(lookupErr, ErrNotFound) {
			committed = true
			s.repo.invalidateSelection()
			if flushErr := tracker.flush(context.WithoutCancel(ctx)); flushErr != nil {
				return ImportReceipt{}, errors.Join(err, flushErr)
			}
		}
		return ImportReceipt{}, fmt.Errorf("import acceptance: %w", err)
	}
	committed = true
	if accepted.Validate() != nil || accepted.Token != token || accepted.Snapshot.Head != next.Head {
		if flushErr := tracker.flush(context.WithoutCancel(ctx)); flushErr != nil {
			return ImportReceipt{}, flushErr
		}
		return ImportReceipt{}, ErrInvalid
	}
	if err = tracker.flush(context.WithoutCancel(ctx)); err != nil {
		return ImportReceipt{}, err
	}
	if index, buildErr := s.repo.buildBlobIndex(context.WithoutCancel(ctx), accepted.Snapshot); buildErr == nil {
		s.repo.storeBlobIndex(accepted.Snapshot.Head.Commit, accepted.Snapshot.Head.Rev.Integer(), index)
	}
	s.repo.setSelectionCIDs(accepted.Snapshot, nil, source.Nodes)
	return accepted.Clone(), nil
}
