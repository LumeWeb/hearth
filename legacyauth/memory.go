package legacyauth

import (
	"context"
	"sync"
)

type MemoryStore struct {
	mu      sync.Mutex
	binding Binding
	current Snapshot
}

func NewMemoryStore(binding Binding) (*MemoryStore, error) {
	if !validBinding(binding) {
		return nil, ErrCorrupt
	}
	return &MemoryStore{binding: binding}, nil
}
func (m *MemoryStore) Load(ctx context.Context) (Snapshot, error) {
	if err := ctx.Err(); err != nil {
		return Snapshot{}, err
	}
	if m == nil {
		return Snapshot{}, ErrCorrupt
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if err := m.current.ValidateBinding(m.binding); err != nil {
		return Snapshot{}, err
	}
	return m.current, nil
}
func (m *MemoryStore) CompareAndSwap(ctx context.Context, prior, next Snapshot) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if m == nil {
		return ErrCorrupt
	}
	if err := ValidateReplacement(m.binding, prior, next); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.current != prior {
		return ErrConflict
	}
	m.current = next
	return nil
}
