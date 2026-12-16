package treeanchor

import (
	"context"
	"sync"

	"example.org/keel/backend/internal/recoverywitness"
	"example.org/keel/backend/internal/witnessmerkle"
)

// MemoryStore is a test-only store. It is neither durable nor independent
// enough to prevent rollback across process restart or infrastructure restore.
type MemoryStore struct {
	mu       sync.Mutex
	binding  Binding
	snapshot Snapshot
	ready    bool
	isBound  bool
}

func NewMemoryStore() *MemoryStore { return &MemoryStore{ready: true} }

func (m *MemoryStore) Initialize(_ context.Context, binding Binding, initial Snapshot) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.isBound {
		if !sameBinding(m.binding, binding) {
			return ErrMismatch
		}
		return nil
	}
	m.binding = cloneBinding(binding)
	m.snapshot = cloneSnapshot(initial)
	m.isBound = true
	return nil
}

func (m *MemoryStore) Ready(_ context.Context, binding Binding) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.ready || !m.isBound || !sameBinding(m.binding, binding) {
		return ErrUnavailable
	}
	return nil
}

func (m *MemoryStore) Current(_ context.Context, binding Binding) (Snapshot, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.ready || !m.isBound || !sameBinding(m.binding, binding) {
		return Snapshot{}, ErrUnavailable
	}
	return cloneSnapshot(m.snapshot), nil
}

func (m *MemoryStore) Advance(_ context.Context, binding Binding, expected recoverywitness.AnchoredTreeHead, next witnessmerkle.SignedTreeHead, proof []witnessmerkle.Hash, receipt recoverywitness.AnchoredTreeHead) (recoverywitness.AnchoredTreeHead, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.ready || !m.isBound || !sameBinding(m.binding, binding) {
		return recoverywitness.AnchoredTreeHead{}, ErrUnavailable
	}
	if sameHead(m.snapshot.Head, next) {
		return cloneReceipt(m.snapshot.Receipt), nil
	}
	if !equalReceipt(m.snapshot.Receipt, expected) || !witnessmerkle.VerifyConsistency(
		m.snapshot.Head.TreeSize, next.TreeSize, m.snapshot.Head.RootHash, next.RootHash, proof) {
		return recoverywitness.AnchoredTreeHead{}, ErrMismatch
	}
	m.snapshot = Snapshot{Head: cloneHead(next), Receipt: cloneReceipt(receipt)}
	return cloneReceipt(receipt), nil
}

func (m *MemoryStore) SetReady(ready bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.ready = ready
}

func sameBinding(left, right Binding) bool {
	return left.LogID == right.LogID && left.WitnessKeyID == right.WitnessKeyID && left.AnchorKeyID == right.AnchorKeyID &&
		string(left.WitnessPublicKey) == string(right.WitnessPublicKey) && string(left.AnchorPublicKey) == string(right.AnchorPublicKey)
}

func cloneBinding(binding Binding) Binding {
	binding.WitnessPublicKey = append([]byte(nil), binding.WitnessPublicKey...)
	binding.AnchorPublicKey = append([]byte(nil), binding.AnchorPublicKey...)
	return binding
}

func cloneSnapshot(snapshot Snapshot) Snapshot {
	snapshot.Head = cloneHead(snapshot.Head)
	snapshot.Receipt = cloneReceipt(snapshot.Receipt)
	return snapshot
}

func cloneHead(head witnessmerkle.SignedTreeHead) witnessmerkle.SignedTreeHead {
	head.Signature = append([]byte(nil), head.Signature...)
	return head
}
