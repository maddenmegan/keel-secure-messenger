package witnessmerkle

import (
	"crypto/sha256"
	"fmt"
	"testing"
)

func testLeaves(count int) [][]byte {
	leaves := make([][]byte, count)
	for i := range leaves {
		leaves[i] = []byte(fmt.Sprintf("KEEL-WITNESS-EVENT-%04d", i))
	}
	return leaves
}

func TestEmptyRootAndDomainSeparation(t *testing.T) {
	if got, want := EmptyRoot(), sha256.Sum256(nil); got != want {
		t.Fatalf("empty root mismatch: got %x want %x", got, want)
	}
	leaf := []byte("event")
	leafHash := LeafHash(leaf)
	plainHash := sha256.Sum256(leaf)
	if leafHash == plainHash {
		t.Fatal("leaf hash must use the 0x00 domain-separation prefix")
	}
	left, right := LeafHash([]byte("left")), LeafHash([]byte("right"))
	if NodeHash(left, right) == NodeHash(right, left) {
		t.Fatal("node hash must preserve left/right ordering")
	}
	var raw [1 + 2*HashSize]byte
	raw[0] = 0x01
	copy(raw[1:1+HashSize], left[:])
	copy(raw[1+HashSize:], right[:])
	if got, want := NodeHash(left, right), sha256.Sum256(raw[:]); got != want {
		t.Fatalf("node hash mismatch: got %x want %x", got, want)
	}
}

func TestInclusionProofsExhaustive(t *testing.T) {
	for count := 1; count <= 96; count++ {
		leaves := testLeaves(count)
		root := TreeHash(leaves)
		for index := 0; index < count; index++ {
			path, err := InclusionProof(leaves, uint64(index))
			if err != nil {
				t.Fatalf("count=%d index=%d: proof error: %v", count, index, err)
			}
			if !VerifyInclusion(LeafHash(leaves[index]), uint64(index), uint64(count), path, root) {
				t.Fatalf("count=%d index=%d: valid proof rejected", count, index)
			}
			if len(path) > MaxProofLength {
				t.Fatalf("count=%d index=%d: proof too long: %d", count, index, len(path))
			}
		}
	}
}

func TestConsistencyProofsExhaustive(t *testing.T) {
	for newSize := 0; newSize <= 96; newSize++ {
		leaves := testLeaves(newSize)
		newRoot := TreeHash(leaves)
		for oldSize := 0; oldSize <= newSize; oldSize++ {
			oldRoot := TreeHash(leaves[:oldSize])
			proof, err := ConsistencyProof(leaves, uint64(oldSize))
			if err != nil {
				t.Fatalf("old=%d new=%d: proof error: %v", oldSize, newSize, err)
			}
			if !VerifyConsistency(uint64(oldSize), uint64(newSize), oldRoot, newRoot, proof) {
				t.Fatalf("old=%d new=%d: valid proof rejected (proof length %d)", oldSize, newSize, len(proof))
			}
		}
	}
}

func TestTamperedAndOutOfRangeProofsRejected(t *testing.T) {
	leaves := testLeaves(19)
	root := TreeHash(leaves)
	path, err := InclusionProof(leaves, 11)
	if err != nil {
		t.Fatal(err)
	}
	if VerifyInclusion(LeafHash([]byte("different")), 11, uint64(len(leaves)), path, root) {
		t.Fatal("tampered leaf accepted")
	}
	if VerifyInclusion(LeafHash(leaves[11]), 11, uint64(len(leaves)), path, EmptyRoot()) {
		t.Fatal("tampered root accepted")
	}
	if VerifyInclusion(LeafHash(leaves[11]), 19, uint64(len(leaves)), path, root) {
		t.Fatal("out-of-range leaf index accepted")
	}
	if VerifyInclusion(LeafHash(leaves[11]), 11, uint64(len(leaves)), append(path, Hash{}), root) {
		t.Fatal("overlong/extra inclusion path accepted")
	}

	consistency, err := ConsistencyProof(leaves, 7)
	if err != nil {
		t.Fatal(err)
	}
	oldRoot := TreeHash(leaves[:7])
	badProof := append([]Hash(nil), consistency...)
	if len(badProof) == 0 {
		t.Fatal("test requires a non-empty consistency proof")
	}
	badProof[0][0] ^= 0x80
	if VerifyConsistency(7, 19, oldRoot, root, badProof) {
		t.Fatal("tampered consistency proof accepted")
	}
	if VerifyConsistency(8, 7, oldRoot, root, consistency) {
		t.Fatal("decreasing tree size accepted")
	}
	if VerifyConsistency(7, 19, oldRoot, root, append(consistency, Hash{})) {
		t.Fatal("extra consistency path node accepted")
	}
}

func TestProofInputValidation(t *testing.T) {
	if _, err := InclusionProof(nil, 0); err != ErrInvalidTree {
		t.Fatalf("empty inclusion input: got %v", err)
	}
	if _, err := InclusionProof(testLeaves(2), 2); err != ErrIndexOutOfRange {
		t.Fatalf("out-of-range inclusion input: got %v", err)
	}
	if _, err := ConsistencyProof(testLeaves(2), 3); err != ErrTreeSizeOutOfRange {
		t.Fatalf("out-of-range consistency input: got %v", err)
	}
	if VerifyInclusion(Hash{}, 0, 0, nil, EmptyRoot()) {
		t.Fatal("inclusion in empty tree accepted")
	}
	if VerifyConsistency(0, 2, Hash{}, TreeHash(testLeaves(2)), nil) {
		t.Fatal("empty tree must be represented by the canonical empty root")
	}
}

func TestTreeHashIsDeterministicAndOrderSensitive(t *testing.T) {
	leaves := testLeaves(8)
	first := TreeHash(leaves)
	if second := TreeHash(leaves); first != second {
		t.Fatal("same ordered input produced different roots")
	}
	reversed := testLeaves(8)
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	if TreeHash(reversed) == first {
		t.Fatal("reordered event list produced same root")
	}
}

func FuzzVerifyInclusionNeverPanics(f *testing.F) {
	leaves := testLeaves(5)
	path, _ := InclusionProof(leaves, 2)
	root := TreeHash(leaves)
	f.Add(uint64(2), uint64(5), []byte(flattenHashes(path)), root[:])
	f.Add(uint64(0), uint64(0), []byte{}, []byte{})
	f.Fuzz(func(t *testing.T, index, treeSize uint64, rawPath, rawRoot []byte) {
		if len(rawPath) > MaxProofLength*HashSize || len(rawRoot) > HashSize {
			return
		}
		var candidateRoot Hash
		if len(rawRoot) == HashSize {
			copy(candidateRoot[:], rawRoot)
		}
		var proof []Hash
		if len(rawPath)%HashSize == 0 {
			for offset := 0; offset < len(rawPath); offset += HashSize {
				var node Hash
				copy(node[:], rawPath[offset:offset+HashSize])
				proof = append(proof, node)
			}
		}
		_ = VerifyInclusion(Hash{}, index, treeSize, proof, candidateRoot)
	})
}

func flattenHashes(hashes []Hash) string {
	out := make([]byte, 0, len(hashes)*HashSize)
	for _, hash := range hashes {
		out = append(out, hash[:]...)
	}
	return string(out)
}

func FuzzVerifyConsistencyNeverPanics(f *testing.F) {
	leaves := testLeaves(9)
	proof, _ := ConsistencyProof(leaves, 5)
	oldRoot := TreeHash(leaves[:5])
	newRoot := TreeHash(leaves)
	emptyRoot := EmptyRoot()
	f.Add(uint64(5), uint64(9), []byte(flattenHashes(proof)), oldRoot[:], newRoot[:])
	f.Add(uint64(0), uint64(0), []byte{}, emptyRoot[:], emptyRoot[:])
	f.Fuzz(func(t *testing.T, oldSize, newSize uint64, rawProof, rawOldRoot, rawNewRoot []byte) {
		if len(rawProof) > MaxProofLength*HashSize || len(rawOldRoot) > HashSize || len(rawNewRoot) > HashSize {
			return
		}
		var oldRoot, newRoot Hash
		if len(rawOldRoot) == HashSize {
			copy(oldRoot[:], rawOldRoot)
		}
		if len(rawNewRoot) == HashSize {
			copy(newRoot[:], rawNewRoot)
		}
		var path []Hash
		if len(rawProof)%HashSize == 0 {
			for offset := 0; offset < len(rawProof); offset += HashSize {
				var node Hash
				copy(node[:], rawProof[offset:offset+HashSize])
				path = append(path, node)
			}
		}
		_ = VerifyConsistency(oldSize, newSize, oldRoot, newRoot, path)
	})
}
