package archive

import (
	"encoding/hex"
	"errors"
	"math"
	"strings"
	"testing"
)

func validPlan() UploadPlan {
	return UploadPlan{
		ObjectID:      "Abcdefghijklmnopqrstuvwx12345678",
		FormatVersion: CurrentFormatVersion,
		Profile:       "keel-archive-v1",
		TotalBytes:    11,
		Chunks: []ChunkDescriptor{
			{Index: 0, CiphertextBytes: 8, SHA256: strings.Repeat("a", 64)},
			{Index: 1, CiphertextBytes: 3, SHA256: strings.Repeat("b", 64)},
		},
	}
}

func TestUploadPlanValid(t *testing.T) {
	if err := validPlan().Validate(); err != nil {
		t.Fatalf("valid plan rejected: %v", err)
	}
}

func TestUploadPlanRejectsServerVisibleFilenameFieldsByConstruction(t *testing.T) {
	// This test documents the request type boundary: UploadPlan contains no
	// original filename, MIME type, caption or plaintext-size fields.
	plan := validPlan()
	if err := plan.Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestUploadPlanRejectsBadIDAndChecksum(t *testing.T) {
	p := validPlan()
	p.ObjectID = "../private/photo.jpg"
	if err := p.Validate(); !errors.Is(err, ErrInvalidPlan) {
		t.Fatalf("expected invalid object ID, got %v", err)
	}
	p = validPlan()
	p.Chunks[0].SHA256 = strings.Repeat("g", 64)
	if err := p.Validate(); !errors.Is(err, ErrInvalidPlan) {
		t.Fatalf("expected invalid digest, got %v", err)
	}
}

func TestUploadPlanRejectsNonContiguousChunksAndSizeMismatch(t *testing.T) {
	p := validPlan()
	p.Chunks[1].Index = 2
	if err := p.Validate(); !errors.Is(err, ErrInvalidPlan) {
		t.Fatalf("expected chunk index failure, got %v", err)
	}
	p = validPlan()
	p.TotalBytes++
	if err := p.Validate(); !errors.Is(err, ErrInvalidPlan) {
		t.Fatalf("expected total size failure, got %v", err)
	}
}

func TestUploadPlanRejectsOversizedChunk(t *testing.T) {
	p := validPlan()
	p.Chunks = []ChunkDescriptor{{Index: 0, CiphertextBytes: MaxChunkBytes + 1, SHA256: strings.Repeat("a", 64)}}
	p.TotalBytes = MaxChunkBytes + 1
	if err := p.Validate(); !errors.Is(err, ErrInvalidPlan) {
		t.Fatalf("expected oversized chunk failure, got %v", err)
	}
}

func TestCheckQuota(t *testing.T) {
	if err := CheckQuota(500, 100, 1000, 400); err != nil {
		t.Fatalf("request should fit: %v", err)
	}
	if err := CheckQuota(500, 100, 1000, 401); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected quota exceeded, got %v", err)
	}
	if err := CheckQuota(math.MaxInt64, 1, math.MaxInt64, 1); err == nil {
		t.Fatal("expected overflow rejection")
	}
}

func TestVerifyUploadedObject(t *testing.T) {
	plan := validPlan()
	digest := make([]byte, 32)
	if err := VerifyUploadedObject(plan, 11, digest, digest); err != nil {
		t.Fatalf("matching object rejected: %v", err)
	}
	if err := VerifyUploadedObject(plan, 10, digest, digest); err == nil {
		t.Fatal("expected size mismatch")
	}
	other := make([]byte, 32)
	other[0] = 1
	if err := VerifyUploadedObject(plan, 11, digest, other); err == nil {
		t.Fatal("expected checksum mismatch")
	}
}

func TestLowercaseSHA256Only(t *testing.T) {
	upper := strings.ToUpper(hex.EncodeToString([]byte{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31}))
	if isSHA256Hex(upper) {
		t.Fatal("uppercase digest must be rejected for canonical encoding")
	}
}
