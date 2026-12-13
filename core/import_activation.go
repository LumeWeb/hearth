package core

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
)

// The accepting actor owns source pin, import receipt, phase and account-event
// intent in one transaction. Public DID publication is an independent check.
type ImportActivationAuthority interface {
	ActorLifecycle
	AcceptedImport(context.Context, string) (ImportReceipt, error)
	ActivateImported(context.Context, PreparedActivation) error
}
type activationCandidate struct {
	expected         Snapshot
	receipt          ImportReceipt
	key, operationID string
}
type PreparedActivation struct{ data *activationCandidate }

func (p PreparedActivation) Valid() bool { return p.data != nil }
func (p PreparedActivation) Expected() Snapshot {
	if !p.Valid() {
		return Snapshot{}
	}
	return p.data.expected.clone()
}
func (p PreparedActivation) Receipt() ImportReceipt {
	if !p.Valid() {
		return ImportReceipt{}
	}
	return p.data.receipt.Clone()
}
func (p PreparedActivation) DestinationKey() string {
	if !p.Valid() {
		return ""
	}
	return p.data.key
}
func (p PreparedActivation) OperationID() string {
	if !p.Valid() {
		return ""
	}
	return p.data.operationID
}
func ValidateImportActivation(current Snapshot, phase AccountPhase, p PreparedActivation) error {
	if !p.Valid() {
		return ErrInvalid
	}
	selected := p.data
	if selected.receipt.Validate() != nil || selected.key == "" || selected.key == selected.receipt.SourceKey || selected.operationID == "" || current.DID != selected.expected.DID || current.Head != selected.expected.Head || current.DID != selected.receipt.Snapshot.DID {
		return ErrInvalid
	}
	if phase == AccountPrepared && current.Head != selected.receipt.Snapshot.Head {
		return ErrConflict
	}
	if phase != AccountPrepared && phase != AccountActive {
		return ErrDenied
	}
	return nil
}

type ImportActivationService struct {
	repo   *Repository
	actor  ImportActivationAuthority
	policy LifecyclePolicy
}

func NewImportActivationService(repo *Repository, policy LifecyclePolicy) (*ImportActivationService, error) {
	if repo == nil || repo.authority == nil || repo.signer == nil || policy == nil {
		return nil, ErrInvalid
	}
	actor, ok := repo.authority.(ImportActivationAuthority)
	if !ok {
		return nil, ErrInvalid
	}
	return &ImportActivationService{repo: repo, actor: actor, policy: policy}, nil
}

// Activate does not publish PLC or infer host ownership from the local signer.
func (s *ImportActivationService) Activate(ctx context.Context, p Principal, id string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || s.repo == nil || s.actor == nil || s.policy == nil || id == "" || len(id) > 256 {
		return ErrInvalid
	}
	if p.Subject != s.repo.did || p.Proof == "" {
		return ErrDenied
	}
	if err := s.policy.AuthorizeOwner(ctx, p, s.repo.did); err != nil {
		return err
	}
	phase, err := s.actor.Status(ctx)
	if err != nil {
		return err
	}
	if phase != AccountPrepared && phase != AccountActive {
		return ErrDenied
	}
	receipt, err := s.actor.AcceptedImport(ctx, id)
	if err != nil {
		return err
	}
	if err = receipt.Validate(); err != nil {
		return err
	}
	if receipt.Snapshot.DID != s.repo.did {
		return ErrInvalid
	}
	if _, err = s.repo.exportSelected(ctx, receipt.Snapshot); err != nil {
		return err
	}
	current, err := s.repo.currentSigned(ctx)
	if err != nil {
		return err
	}
	if phase == AccountPrepared && current.Head != receipt.Snapshot.Head {
		return ErrConflict
	}
	public, err := s.repo.signer.PublicKey(ctx)
	if err != nil {
		return err
	}
	if public == nil || public.DIDKey() == receipt.SourceKey {
		return ErrDenied
	}
	if err = s.policy.VerifyPublishedIdentity(ctx, s.repo.did); err != nil {
		return err
	}
	if err = s.policy.AuthorizeOwner(ctx, p, s.repo.did); err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(id))
	candidate := PreparedActivation{data: &activationCandidate{expected: current.clone(), receipt: receipt.Clone(), key: public.DIDKey(), operationID: "acct:import-activate:" + hex.EncodeToString(digest[:16])}}
	if err = ctx.Err(); err != nil {
		return err
	}
	return s.actor.ActivateImported(ctx, candidate)
}
