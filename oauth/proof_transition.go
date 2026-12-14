package oauth

import "context"

// Proof consumption and service-state mutation are one compare-and-swap, so a
// revoked family cannot authorize a request on the strength of a stale read.
func (a *ProofAuthority) transitionProof(ctx context.Context, role Role, p checkedProof, apply func(*state, int64) error) error {
	return a.change(ctx, func(v *state, now int64) error {
		if err := a.consumeWithin(v, role, p, now); err != nil {
			return err
		}
		return apply(v, now)
	})
}
