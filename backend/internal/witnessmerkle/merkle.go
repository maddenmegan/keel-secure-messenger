// Package witnessmerkle implements the SHA-256 Merkle tree primitives used by
// KEEL's future Recovery Witness transparency log.
//
// The tree shape, leaf/node domain separation, inclusion proofs and
// consistency proofs follow RFC 9162, Sections 2.1.1–2.1.4. This package is a
// cryptographic primitive only: it does not persist a log, sign tree heads,
// establish witness independence, or prevent split-view attacks by itself.
package witnessmerkle

import (
	"crypto/sha256"
	"errors"
)

const (
	HashSize       = sha256.Size
	MaxProofLength = 64 // A uint64-sized tree cannot require more than 64 nodes.
)

var (
	ErrInvalidTree        = errors.New("invalid Merkle tree input")
	ErrInvalidProof       = errors.New("invalid Merkle proof input")
	ErrIndexOutOfRange    = errors.New("Merkle leaf index out of range")
	ErrTreeSizeOutOfRange = errors.New("Merkle tree size out of range")
)

// Hash is a SHA-256 Merkle node hash.
type Hash [HashSize]byte

// EmptyRoot is the Merkle Tree Hash of an empty list, SHA256("").
func EmptyRoot() Hash { return sha256.Sum256(nil) }

// LeafHash hashes a leaf using RFC 9162's leaf prefix (0x00).
func LeafHash(leaf []byte) Hash {
	input := make([]byte, 1+len(leaf))
	input[0] = 0x00
	copy(input[1:], leaf)
	return sha256.Sum256(input)
}

// NodeHash hashes two child hashes using RFC 9162's node prefix (0x01).
func NodeHash(left, right Hash) Hash {
	var input [1 + 2*HashSize]byte
	input[0] = 0x01
	copy(input[1:1+HashSize], left[:])
	copy(input[1+HashSize:], right[:])
	return sha256.Sum256(input[:])
}

// TreeHash returns the Merkle Tree Hash for the ordered leaves. The empty
// input produces EmptyRoot. The input slice is never modified.
func TreeHash(leaves [][]byte) Hash {
	if len(leaves) == 0 {
		return EmptyRoot()
	}
	return treeHashHashes(leafHashes(leaves))
}

// InclusionProof returns the minimal audit path for leaves[index].
func InclusionProof(leaves [][]byte, index uint64) ([]Hash, error) {
	if len(leaves) == 0 {
		return nil, ErrInvalidTree
	}
	if index >= uint64(len(leaves)) {
		return nil, ErrIndexOutOfRange
	}
	return inclusionPath(leafHashes(leaves), int(index)), nil
}

// VerifyInclusion verifies that leafHash occurs at index in the tree described
// by root. The verifier rejects out-of-range indexes and overlong paths.
func VerifyInclusion(leafHash Hash, index, treeSize uint64, path []Hash, root Hash) bool {
	if treeSize == 0 || index >= treeSize || len(path) > MaxProofLength {
		return false
	}

	fn := index
	sn := treeSize - 1
	r := leafHash
	for _, sibling := range path {
		if fn&1 == 1 || fn == sn {
			r = NodeHash(sibling, r)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			r = NodeHash(r, sibling)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && r == root
}

// ConsistencyProof returns the minimal proof that the first oldSize leaves of
// leaves are identical to the first oldSize leaves committed by the full tree.
// For oldSize == 0 or oldSize == len(leaves), the proof is empty.
func ConsistencyProof(leaves [][]byte, oldSize uint64) ([]Hash, error) {
	if oldSize > uint64(len(leaves)) {
		return nil, ErrTreeSizeOutOfRange
	}
	if oldSize == 0 || oldSize == uint64(len(leaves)) {
		return nil, nil
	}
	return subproof(int(oldSize), leafHashes(leaves), true), nil
}

// VerifyConsistency verifies that oldRoot is a valid prefix of newRoot.
// Empty-to-any-tree and equal-size cases are handled explicitly. For every
// other case the proof must be non-empty and no longer than 64 hashes.
func VerifyConsistency(oldSize, newSize uint64, oldRoot, newRoot Hash, proof []Hash) bool {
	if oldSize > newSize || len(proof) > MaxProofLength {
		return false
	}
	if oldSize == 0 {
		return len(proof) == 0 && oldRoot == EmptyRoot()
	}
	if oldSize == newSize {
		return len(proof) == 0 && oldRoot == newRoot
	}
	if len(proof) == 0 {
		return false
	}

	fn := oldSize - 1
	sn := newSize - 1
	for fn&1 == 1 {
		fn >>= 1
		sn >>= 1
	}

	var fr, sr Hash
	proofIndex := 0
	if fn == 0 {
		fr = oldRoot
		sr = oldRoot
	} else {
		fr = proof[0]
		sr = proof[0]
		proofIndex = 1
	}

	for ; proofIndex < len(proof); proofIndex++ {
		if sn == 0 {
			return false
		}
		p := proof[proofIndex]
		if fn&1 == 1 || fn == sn {
			fr = NodeHash(p, fr)
			sr = NodeHash(p, sr)
			for fn&1 == 0 && fn != 0 {
				fn >>= 1
				sn >>= 1
			}
		} else {
			sr = NodeHash(sr, p)
		}
		fn >>= 1
		sn >>= 1
	}
	return sn == 0 && fr == oldRoot && sr == newRoot
}

func leafHashes(leaves [][]byte) []Hash {
	hashes := make([]Hash, len(leaves))
	for i, leaf := range leaves {
		hashes[i] = LeafHash(leaf)
	}
	return hashes
}

func treeHashHashes(leaves []Hash) Hash {
	switch len(leaves) {
	case 0:
		return EmptyRoot()
	case 1:
		return leaves[0]
	default:
		k := largestPowerOfTwoLessThan(len(leaves))
		return NodeHash(treeHashHashes(leaves[:k]), treeHashHashes(leaves[k:]))
	}
}

func inclusionPath(leaves []Hash, index int) []Hash {
	if len(leaves) == 1 {
		return nil
	}
	k := largestPowerOfTwoLessThan(len(leaves))
	if index < k {
		path := inclusionPath(leaves[:k], index)
		return append(path, treeHashHashes(leaves[k:]))
	}
	path := inclusionPath(leaves[k:], index-k)
	return append(path, treeHashHashes(leaves[:k]))
}

func subproof(oldSize int, leaves []Hash, complete bool) []Hash {
	if oldSize == len(leaves) {
		if complete {
			return nil
		}
		return []Hash{treeHashHashes(leaves)}
	}
	k := largestPowerOfTwoLessThan(len(leaves))
	if oldSize <= k {
		proof := subproof(oldSize, leaves[:k], complete)
		return append(proof, treeHashHashes(leaves[k:]))
	}
	proof := subproof(oldSize-k, leaves[k:], false)
	return append(proof, treeHashHashes(leaves[:k]))
}

func largestPowerOfTwoLessThan(n int) int {
	// n is always greater than one at call sites.
	k := 1
	for k<<1 < n {
		k <<= 1
	}
	return k
}
