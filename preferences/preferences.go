package preferences

import (
	"context"
	"encoding/json"
	hearth "go.lumeweb.com/hearth/core"

	"github.com/bluesky-social/indigo/atproto/syntax"
)

// Private preference state has an independent authority and is never signed
// into the repository, published to event subscribers or shared with OAuth.
type PreferenceState interface {
	Load(context.Context, syntax.DID) ([]json.RawMessage, error)
	Replace(context.Context, syntax.DID, []json.RawMessage) error
}
type PreferenceAuthorizer interface {
	AuthorizePreferences(context.Context, hearth.Principal, syntax.DID) error
}
type Preferences struct {
	actor  syntax.DID
	state  PreferenceState
	policy PreferenceAuthorizer
}

func NewPreferences(actor syntax.DID, state PreferenceState, policy PreferenceAuthorizer) (*Preferences, error) {
	if _, err := syntax.ParseDID(actor.String()); err != nil || state == nil || policy == nil {
		return nil, hearth.ErrInvalid
	}
	return &Preferences{actor: actor, state: state, policy: policy}, nil
}

const MaxPreferenceBytes = 2_100_000

func ValidatePreferences(items []json.RawMessage) error {
	if items == nil {
		return hearth.ErrInvalid
	}
	size := 2
	for i, item := range items {
		if i > 0 {
			size++
		}
		if len(item) > MaxPreferenceBytes-size || !json.Valid(item) {
			return hearth.ErrInvalid
		}
		size += len(item)
		var typed struct {
			Type string `json:"$type"`
		}
		if json.Unmarshal(item, &typed) != nil || typed.Type == "" {
			return hearth.ErrInvalid
		}
	}
	return nil
}
func copyPreferences(items []json.RawMessage) []json.RawMessage {
	copied := make([]json.RawMessage, len(items))
	for i, item := range items {
		copied[i] = append([]byte(nil), item...)
	}
	return copied
}
func (p *Preferences) authorize(ctx context.Context, owner hearth.Principal) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if p == nil || p.state == nil || p.policy == nil {
		return hearth.ErrInvalid
	}
	if owner.Subject != p.actor || owner.Proof == "" {
		return hearth.ErrDenied
	}
	return p.policy.AuthorizePreferences(ctx, owner, p.actor)
}
func (p *Preferences) Load(ctx context.Context, owner hearth.Principal) ([]json.RawMessage, error) {
	if err := p.authorize(ctx, owner); err != nil {
		return nil, err
	}
	items, err := p.state.Load(ctx, p.actor)
	if err != nil {
		return nil, err
	}
	if items == nil {
		items = []json.RawMessage{}
	}
	if err = ValidatePreferences(items); err != nil {
		return nil, err
	}
	if err = p.authorize(ctx, owner); err != nil {
		return nil, err
	}
	return copyPreferences(items), ctx.Err()
}
func (p *Preferences) Replace(ctx context.Context, owner hearth.Principal, items []json.RawMessage) error {
	if err := p.authorize(ctx, owner); err != nil {
		return err
	}
	if err := ValidatePreferences(items); err != nil {
		return err
	}
	if err := p.authorize(ctx, owner); err != nil {
		return err
	}
	return p.state.Replace(ctx, p.actor, copyPreferences(items))
}
