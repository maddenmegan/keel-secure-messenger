// Package archive defines the server-side validation boundary for encrypted
// archive uploads. It does not encrypt/decrypt content or claim that bytes are
// cryptographically private; those guarantees must come from a reviewed
// client-side encryption implementation and an authenticated upload flow.
package archive

import (
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"strings"
)

const (
	CurrentFormatVersion uint16 = 1
	MaxChunkBytes               = 8 << 20 // 8 MiB ciphertext per independently retryable chunk.
	MaxChunks                   = 8192
)

var (
	ErrInvalidPlan   = errors.New("invalid archive upload plan")
	ErrQuotaExceeded = errors.New("archive storage quota exceeded")
)

type ChunkDescriptor struct {
	Index           uint32 `json:"index"`
	CiphertextBytes int64  `json:"ciphertext_bytes"`
	SHA256          string `json:"sha256"`
}

// UploadPlan intentionally has no filename, MIME type, caption, plaintext
// length, or user-controlled storage path. Such metadata belongs inside the
// encrypted manifest, not in server-visible API fields.
type UploadPlan struct {
	ObjectID      string            `json:"object_id"`
	FormatVersion uint16            `json:"format_version"`
	Profile       string            `json:"profile"`
	TotalBytes    int64             `json:"total_ciphertext_bytes"`
	Chunks        []ChunkDescriptor `json:"chunks"`
}

func (p UploadPlan) Validate() error {
	if !isOpaqueObjectID(p.ObjectID) {
		return fmt.Errorf("%w: object_id must be a 32-character base64url token", ErrInvalidPlan)
	}
	if p.FormatVersion != CurrentFormatVersion {
		return fmt.Errorf("%w: unsupported format_version %d", ErrInvalidPlan, p.FormatVersion)
	}
	if !isProfileID(p.Profile) {
		return fmt.Errorf("%w: profile identifier is invalid", ErrInvalidPlan)
	}
	if p.TotalBytes <= 0 {
		return fmt.Errorf("%w: total ciphertext size must be positive", ErrInvalidPlan)
	}
	if len(p.Chunks) == 0 || len(p.Chunks) > MaxChunks {
		return fmt.Errorf("%w: chunk count must be between 1 and %d", ErrInvalidPlan, MaxChunks)
	}

	var total int64
	for i, chunk := range p.Chunks {
		if chunk.Index != uint32(i) {
			return fmt.Errorf("%w: chunks must be contiguous and zero-indexed", ErrInvalidPlan)
		}
		if chunk.CiphertextBytes <= 0 || chunk.CiphertextBytes > MaxChunkBytes {
			return fmt.Errorf("%w: chunk %d size is outside the allowed range", ErrInvalidPlan, i)
		}
		if !isSHA256Hex(chunk.SHA256) {
			return fmt.Errorf("%w: chunk %d checksum must be a 32-byte SHA-256 hex digest", ErrInvalidPlan, i)
		}
		if total > math.MaxInt64-chunk.CiphertextBytes {
			return fmt.Errorf("%w: ciphertext size overflow", ErrInvalidPlan)
		}
		total += chunk.CiphertextBytes
	}
	if total != p.TotalBytes {
		return fmt.Errorf("%w: total size mismatch: declared %d, chunks sum to %d", ErrInvalidPlan, p.TotalBytes, total)
	}
	return nil
}

// CheckQuota performs overflow-safe accounting. Call it while holding the
// account quota row lock (for example SELECT ... FOR UPDATE in PostgreSQL).
func CheckQuota(committed, reserved, quota, requested int64) error {
	if committed < 0 || reserved < 0 || quota < 0 || requested <= 0 {
		return errors.New("quota values must be non-negative and requested bytes positive")
	}
	if committed > math.MaxInt64-reserved {
		return errors.New("stored byte count overflow")
	}
	used := committed + reserved
	if used > quota || requested > quota-used {
		return ErrQuotaExceeded
	}
	return nil
}

// VerifyUploadedObject checks the provider-observed ciphertext size and digest
// before the API marks an object committed. Do not treat an S3 ETag as a
// SHA-256 checksum for multipart uploads.
func VerifyUploadedObject(plan UploadPlan, observedBytes int64, expectedDigest, observedDigest []byte) error {
	if err := plan.Validate(); err != nil {
		return err
	}
	if observedBytes != plan.TotalBytes {
		return errors.New("uploaded ciphertext size does not match reservation")
	}
	if len(expectedDigest) != 32 || len(observedDigest) != 32 {
		return errors.New("uploaded object checksum must be exactly 32 bytes")
	}
	if !equalBytes(expectedDigest, observedDigest) {
		return errors.New("uploaded ciphertext checksum mismatch")
	}
	return nil
}

func isOpaqueObjectID(value string) bool {
	if len(value) != 32 {
		return false
	}
	for _, r := range value {
		if !(r >= 'A' && r <= 'Z' || r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			return false
		}
	}
	return true
}

func isProfileID(value string) bool {
	if len(value) == 0 || len(value) > 64 || strings.TrimSpace(value) != value {
		return false
	}
	for i, r := range value {
		valid := r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '_'
		if !valid || i == 0 && !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9') {
			return false
		}
	}
	return true
}

func isSHA256Hex(value string) bool {
	if len(value) != 64 || strings.ToLower(value) != value {
		return false
	}
	decoded, err := hex.DecodeString(value)
	return err == nil && len(decoded) == 32
}

func equalBytes(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var diff byte
	for i := range a {
		diff |= a[i] ^ b[i]
	}
	return diff == 0
}
