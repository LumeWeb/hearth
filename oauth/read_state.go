package oauth

import "context"

func (s *Server) readState(ctx context.Context) (state, error) {
	if s == nil || s.proof == nil {
		return state{}, ErrCorrupt
	}
	old, err := s.proof.config.Store.Load(ctx)
	if err != nil {
		return state{}, err
	}
	if err = old.ValidateBinding(s.proof.config.Actor, s.proof.config.Issuer); err != nil {
		return state{}, err
	}
	if old.IsAbsent() {
		return state{}, ErrInvalidToken
	}
	v, err := decode(old)
	if err != nil {
		return state{}, err
	}
	if s.proof.config.Clock().Unix() < v.LastTime {
		return state{}, ErrClock
	}
	return v, nil
}
