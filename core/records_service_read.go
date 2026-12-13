package core

import (
	"context"

	"github.com/bluesky-social/indigo/atproto/syntax"
	"github.com/ipfs/go-cid"
)

func (s *RecordService) read(ctx context.Context, p Principal) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s == nil || s.repo == nil || s.policy == nil {
		return ErrInvalid
	}
	if p.Subject != "" {
		if _, err := syntax.ParseDID(p.Subject.String()); err != nil {
			return ErrDenied
		}
	}
	if err := s.policy.AuthorizeRead(ctx, p, s.repo.did); err != nil {
		return err
	}
	return ctx.Err()
}
func (s *RecordService) Get(ctx context.Context, p Principal, path string) (RecordView, error) {
	if err := s.read(ctx, p); err != nil {
		return RecordView{}, err
	}
	return s.repo.GetRecord(ctx, path)
}
func (s *RecordService) List(ctx context.Context, p Principal, q RecordQuery) (RecordPage, error) {
	if err := s.read(ctx, p); err != nil {
		return RecordPage{}, err
	}
	return s.repo.ListRecords(ctx, q)
}
func (s *RecordService) Collections(ctx context.Context, p Principal) ([]syntax.NSID, error) {
	if err := s.read(ctx, p); err != nil {
		return nil, err
	}
	return s.repo.ListCollections(ctx)
}
func (s *RecordService) Head(ctx context.Context, p Principal) (Head, error) {
	if err := s.read(ctx, p); err != nil {
		return Head{}, err
	}
	return s.repo.GetHead(ctx)
}
func (s *RecordService) Export(ctx context.Context, p Principal) ([]byte, error) {
	if err := s.read(ctx, p); err != nil {
		return nil, err
	}
	return s.repo.Export(ctx)
}
func (s *RecordService) Proof(ctx context.Context, p Principal, path string) ([]byte, error) {
	if err := s.read(ctx, p); err != nil {
		return nil, err
	}
	return s.repo.GetRecordProof(ctx, path)
}
func (s *RecordService) Blocks(ctx context.Context, p Principal, ids []cid.Cid) ([]byte, error) {
	if err := s.read(ctx, p); err != nil {
		return nil, err
	}
	return s.repo.GetBlocks(ctx, ids)
}
