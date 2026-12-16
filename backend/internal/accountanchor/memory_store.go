package accountanchor

import (
	"context"
	"sync"
)

// MemoryStore is only a deterministic test/development fake. It is not a
// rollback-resistant anchor and must never be used by a deployed Witness.
type MemoryStore struct {
	mu       sync.Mutex
	accounts map[string]Snapshot
	ready    bool
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{accounts: make(map[string]Snapshot), ready: true}
}

func (m *MemoryStore) Ready(context.Context) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.ready {
		return ErrUnavailable
	}
	return nil
}

func (m *MemoryStore) RegisterRoot(_ context.Context, binding RootBinding) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.ready {
		return ErrUnavailable
	}
	if current, ok := m.accounts[binding.AccountID]; ok {
		if sameBinding(current.Binding, binding) {
			return nil
		}
		return ErrMismatch
	}
	m.accounts[binding.AccountID] = Snapshot{Binding: cloneBinding(binding)}
	return nil
}

func (m *MemoryStore) AdvanceHead(_ context.Context, binding RootBinding, version uint64, digest [32]byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.ready {
		return ErrUnavailable
	}
	current, ok := m.accounts[binding.AccountID]
	if !ok || !sameBinding(current.Binding, binding) {
		return ErrMismatch
	}
	if version == current.EnvelopeVersion && digest == current.PayloadDigest {
		return nil
	}
	if current.EnvelopeVersion == ^uint64(0) || version != current.EnvelopeVersion+1 {
		return ErrMismatch
	}
	current.EnvelopeVersion, current.PayloadDigest = version, digest
	m.accounts[binding.AccountID] = current
	return nil
}

func (m *MemoryStore) VerifyHead(_ context.Context, binding RootBinding, version uint64, digest [32]byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.ready {
		return ErrUnavailable
	}
	current, ok := m.accounts[binding.AccountID]
	if !ok || !sameBinding(current.Binding, binding) || current.EnvelopeVersion != version || current.PayloadDigest != digest {
		return ErrMismatch
	}
	return nil
}

func (m *MemoryStore) SetReady(ready bool) { m.mu.Lock(); defer m.mu.Unlock(); m.ready = ready }

var _ Store = (*MemoryStore)(nil)
