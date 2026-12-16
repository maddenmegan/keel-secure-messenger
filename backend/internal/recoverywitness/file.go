package recoverywitness

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

const (
	fileWitnessHeader       = "KEEL-WITNESS-LOG-V1\n"
	witnessRecordDomain     = "KEEL-WITNESS-LOG-RECORD-V1\n"
	maxWitnessRecordBytes   = 64 << 10
	maxWitnessLogBytes      = 256 << 20
	fileWitnessRecordSchema = 1
)

var (
	ErrWitnessClosed   = errors.New("witness log is closed")
	ErrWitnessLocked   = errors.New("witness log is already open by another process")
	ErrWitnessPoisoned = errors.New("witness log encountered an uncertain write; reopen after recovery")
)

type witnessRecord struct {
	SchemaVersion     int    `json:"schema_version"`
	Sequence          uint64 `json:"sequence"`
	PreviousHash      string `json:"previous_hash"`
	EventType         string `json:"event_type"`
	AccountID         string `json:"account_id"`
	RootPublicKey     []byte `json:"root_public_key,omitempty"`
	EnvelopeVersion   uint64 `json:"envelope_version,omitempty"`
	CanonicalPayload  []byte `json:"canonical_payload,omitempty"`
	RootSignature     []byte `json:"root_signature,omitempty"`
	BootstrapEventID  string `json:"bootstrap_event_id,omitempty"`
	AttestationDigest []byte `json:"attestation_digest,omitempty"`
	EventSignature    []byte `json:"event_signature"`
}

// FileWitness is a durable, single-process reference implementation of the
// Recovery Witness state machine. It uses a framed, checksummed, hash-chained
// append-only event log and fsyncs each accepted event before mutating memory.
// It is suitable for local development and crash-recovery tests only; it is
// NOT a production independent witness (no HSM/KMS, remote administration
// boundary, replicated consensus, signed tree heads, or external anchoring).
type FileWitness struct {
	mu       sync.RWMutex
	memory   *MemoryWitness
	file     *os.File
	lockFile *os.File
	path     string
	sequence uint64
	chain    [32]byte
	closed   bool
	poisoned bool
}

// OpenFileWitness opens or creates a witness log at path. The parent directory
// must already exist, be a real directory (not a symlink), and be private
// (0700 or stricter). The log and lock files are created with 0600 permissions.
func OpenFileWitness(path, logID string, privateKey ed25519.PrivateKey, now func() time.Time) (*FileWitness, error) {
	if path == "" {
		return nil, errors.New("witness log path is required")
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, fmt.Errorf("resolve witness log path: %w", err)
	}
	parent := filepath.Dir(absPath)
	parentInfo, err := os.Lstat(parent)
	if err != nil {
		return nil, fmt.Errorf("inspect witness log directory: %w", err)
	}
	if !parentInfo.IsDir() || parentInfo.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("witness log parent must be a real directory, not a symlink")
	}
	if parentInfo.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("witness log directory permissions are too broad (%04o); use 0700", parentInfo.Mode().Perm())
	}

	memory, err := NewMemoryWitness(logID, privateKey, now)
	if err != nil {
		return nil, err
	}
	lockPath := absPath + ".lock"
	lockFD, err := syscall.Open(lockPath, syscall.O_CREAT|syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("open witness lock without following symlinks: %w", err)
	}
	lockFile := os.NewFile(uintptr(lockFD), lockPath)
	if lockFile == nil {
		_ = syscall.Close(lockFD)
		return nil, errors.New("create witness lock file handle")
	}
	if err := lockFile.Chmod(0o600); err != nil {
		_ = lockFile.Close()
		return nil, fmt.Errorf("secure witness lock file: %w", err)
	}
	if err := syscall.Flock(int(lockFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = lockFile.Close()
		if errors.Is(err, syscall.EWOULDBLOCK) || errors.Is(err, syscall.EAGAIN) {
			return nil, ErrWitnessLocked
		}
		return nil, fmt.Errorf("lock witness log: %w", err)
	}

	cleanup := func(file *os.File) {
		if file != nil {
			_ = file.Close()
		}
		_ = syscall.Flock(int(lockFile.Fd()), syscall.LOCK_UN)
		_ = lockFile.Close()
	}

	fileFD, err := syscall.Open(absPath, syscall.O_CREAT|syscall.O_RDWR|syscall.O_CLOEXEC|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		cleanup(nil)
		return nil, fmt.Errorf("open witness log without following symlinks: %w", err)
	}
	file := os.NewFile(uintptr(fileFD), absPath)
	if file == nil {
		_ = syscall.Close(fileFD)
		cleanup(nil)
		return nil, errors.New("create witness log file handle")
	}
	if err := file.Chmod(0o600); err != nil {
		cleanup(file)
		return nil, fmt.Errorf("secure witness log file: %w", err)
	}
	info, err := file.Stat()
	if err != nil {
		cleanup(file)
		return nil, fmt.Errorf("inspect witness log file: %w", err)
	}
	if !info.Mode().IsRegular() || info.Size() > maxWitnessLogBytes {
		cleanup(file)
		return nil, errors.New("witness log must be a regular file no larger than 256 MiB")
	}

	w := &FileWitness{memory: memory, file: file, lockFile: lockFile, path: absPath}
	if err := w.loadOrInitialize(); err != nil {
		_ = w.closeFiles()
		return nil, err
	}
	return w, nil
}

func (w *FileWitness) loadOrInitialize() error {
	info, err := w.file.Stat()
	if err != nil {
		return err
	}
	if info.Size() == 0 {
		if err := writeFull(w.file, []byte(fileWitnessHeader)); err != nil {
			return fmt.Errorf("initialize witness log header: %w", err)
		}
		if err := w.file.Sync(); err != nil {
			return fmt.Errorf("sync witness log header: %w", err)
		}
		return syncDirectory(filepath.Dir(w.path))
	}

	header := make([]byte, len(fileWitnessHeader))
	if _, err := w.file.ReadAt(header, 0); err != nil {
		return fmt.Errorf("read witness log header: %w", err)
	}
	if string(header) != fileWitnessHeader {
		return errors.New("witness log header is invalid")
	}
	return w.replay()
}

func (w *FileWitness) replay() error {
	if _, err := w.file.Seek(int64(len(fileWitnessHeader)), io.SeekStart); err != nil {
		return err
	}
	lastGoodOffset := int64(len(fileWitnessHeader))
	for {
		frameStart, err := w.file.Seek(0, io.SeekCurrent)
		if err != nil {
			return err
		}
		var lengthBytes [4]byte
		_, err = io.ReadFull(w.file, lengthBytes[:])
		if errors.Is(err, io.EOF) {
			break
		}
		if errors.Is(err, io.ErrUnexpectedEOF) {
			return w.truncateIncompleteTail(lastGoodOffset)
		}
		if err != nil {
			return fmt.Errorf("read witness frame length: %w", err)
		}
		length := binary.BigEndian.Uint32(lengthBytes[:])
		if length == 0 || length > maxWitnessRecordBytes {
			return fmt.Errorf("invalid witness record length %d at offset %d", length, frameStart)
		}
		body := make([]byte, int(length))
		if _, err := io.ReadFull(w.file, body); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return w.truncateIncompleteTail(lastGoodOffset)
			}
			return fmt.Errorf("read witness record body: %w", err)
		}
		var storedChecksum [32]byte
		if _, err := io.ReadFull(w.file, storedChecksum[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
				return w.truncateIncompleteTail(lastGoodOffset)
			}
			return fmt.Errorf("read witness record checksum: %w", err)
		}
		calculated := chainedRecordHash(w.chain, body)
		if subtle.ConstantTimeCompare(calculated[:], storedChecksum[:]) != 1 {
			return fmt.Errorf("witness record checksum mismatch at offset %d", frameStart)
		}
		var record witnessRecord
		decoder := json.NewDecoder(bytes.NewReader(body))
		decoder.DisallowUnknownFields()
		if err := decoder.Decode(&record); err != nil {
			return fmt.Errorf("decode witness record at offset %d: %w", frameStart, err)
		}
		var trailing any
		if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
			return fmt.Errorf("witness record at offset %d contains trailing data", frameStart)
		}
		eventSignature := append([]byte(nil), record.EventSignature...)
		record.EventSignature = nil
		signingPayload, err := witnessRecordSigningPayload(record)
		if err != nil || len(eventSignature) != ed25519.SignatureSize || !ed25519.Verify(w.memory.publicKey, signingPayload, eventSignature) {
			return fmt.Errorf("witness record signature mismatch at offset %d", frameStart)
		}
		record.EventSignature = eventSignature
		if err := w.applyRecord(record, calculated); err != nil {
			return fmt.Errorf("replay witness record at offset %d: %w", frameStart, err)
		}
		lastGoodOffset, err = w.file.Seek(0, io.SeekCurrent)
		if err != nil {
			return err
		}
	}
	_, err := w.file.Seek(0, io.SeekEnd)
	return err
}

func (w *FileWitness) applyRecord(record witnessRecord, recordHash [32]byte) error {
	if record.SchemaVersion != fileWitnessRecordSchema || record.Sequence != w.sequence+1 || record.PreviousHash != hex.EncodeToString(w.chain[:]) || !validOpaque(record.AccountID) {
		return errors.New("witness record sequence, chain or schema mismatch")
	}
	switch record.EventType {
	case "register_root":
		if len(record.RootPublicKey) != ed25519.PublicKeySize || record.EnvelopeVersion != 0 || len(record.CanonicalPayload) != 0 || len(record.RootSignature) != 0 {
			return ErrInvalid
		}
		if record.BootstrapEventID == "" && len(record.AttestationDigest) == 0 {
			if err := w.memory.RegisterAccountRoot(record.AccountID, ed25519.PublicKey(record.RootPublicKey)); err != nil {
				return err
			}
		} else {
			if !validOpaque(record.BootstrapEventID) || len(record.AttestationDigest) != sha256.Size {
				return ErrInvalid
			}
			var digest [32]byte
			copy(digest[:], record.AttestationDigest)
			if err := w.memory.RegisterAccountRootAttested(record.AccountID, ed25519.PublicKey(record.RootPublicKey), record.BootstrapEventID, digest); err != nil {
				return err
			}
		}
	case "attest_root":
		if len(record.RootPublicKey) != 0 || record.EnvelopeVersion != 0 || len(record.CanonicalPayload) != 0 || len(record.RootSignature) != 0 || !validOpaque(record.BootstrapEventID) || len(record.AttestationDigest) != sha256.Size {
			return ErrInvalid
		}
		var digest [32]byte
		copy(digest[:], record.AttestationDigest)
		w.memory.mu.RLock()
		rootPublicKey, registered := w.memory.roots[record.AccountID]
		w.memory.mu.RUnlock()
		if !registered {
			return ErrNotRegistered
		}
		if err := w.memory.RegisterAccountRootAttested(record.AccountID, rootPublicKey, record.BootstrapEventID, digest); err != nil {
			return err
		}
	case "append_envelope":
		if len(record.RootPublicKey) != 0 || record.EnvelopeVersion == 0 || len(record.CanonicalPayload) == 0 || len(record.RootSignature) != ed25519.SignatureSize {
			return ErrInvalid
		}
		if err := w.memory.AppendEnvelope(record.AccountID, record.EnvelopeVersion, record.CanonicalPayload, record.RootSignature); err != nil {
			return err
		}
	default:
		return ErrInvalid
	}
	w.sequence = record.Sequence
	w.chain = recordHash
	return nil
}

func (w *FileWitness) truncateIncompleteTail(offset int64) error {
	if err := w.file.Truncate(offset); err != nil {
		return fmt.Errorf("truncate incomplete final witness record: %w", err)
	}
	if err := w.file.Sync(); err != nil {
		return fmt.Errorf("sync recovered witness log: %w", err)
	}
	_, err := w.file.Seek(0, io.SeekEnd)
	return err
}

func (w *FileWitness) append(record witnessRecord) error {
	if w.closed {
		return ErrWitnessClosed
	}
	if w.poisoned {
		return ErrWitnessPoisoned
	}
	record.SchemaVersion = fileWitnessRecordSchema
	record.Sequence = w.sequence + 1
	record.PreviousHash = hex.EncodeToString(w.chain[:])
	signingPayload, err := witnessRecordSigningPayload(record)
	if err != nil {
		return fmt.Errorf("encode witness record signing payload: %w", err)
	}
	record.EventSignature = ed25519.Sign(w.memory.privateKey, signingPayload)
	body, err := json.Marshal(record)
	if err != nil {
		return fmt.Errorf("encode witness record: %w", err)
	}
	if len(body) == 0 || len(body) > maxWitnessRecordBytes {
		return errors.New("witness record exceeds configured size limit")
	}
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(body)))
	recordHash := chainedRecordHash(w.chain, body)
	info, err := w.file.Stat()
	if err != nil {
		return fmt.Errorf("inspect witness log before append: %w", err)
	}
	frameSize := int64(len(length) + len(body) + len(recordHash))
	if info.Size() > maxWitnessLogBytes-frameSize {
		return errors.New("witness log reached its 256 MiB development limit")
	}
	if err := writeFull(w.file, length[:]); err != nil {
		w.poisoned = true
		return fmt.Errorf("write witness frame length (reopen required): %w", err)
	}
	if err := writeFull(w.file, body); err != nil {
		w.poisoned = true
		return fmt.Errorf("write witness frame body (reopen required): %w", err)
	}
	if err := writeFull(w.file, recordHash[:]); err != nil {
		w.poisoned = true
		return fmt.Errorf("write witness frame checksum (reopen required): %w", err)
	}
	if err := w.file.Sync(); err != nil {
		w.poisoned = true
		return fmt.Errorf("sync witness record (reopen required): %w", err)
	}
	if err := w.applyRecord(record, recordHash); err != nil {
		// The durable event is now on disk. Any disagreement between the
		// validated preconditions and in-memory application is fail-stop.
		w.poisoned = true
		return fmt.Errorf("apply durable witness record (reopen required): %w", err)
	}
	return nil
}

func (w *FileWitness) RegisterAccountRoot(accountID string, rootPublicKey ed25519.PublicKey) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return ErrWitnessClosed
	}
	if w.poisoned {
		return ErrWitnessPoisoned
	}
	if !validOpaque(accountID) || len(rootPublicKey) != ed25519.PublicKeySize {
		return ErrInvalid
	}
	w.memory.mu.RLock()
	existing, exists := w.memory.roots[accountID]
	w.memory.mu.RUnlock()
	if exists {
		if subtle.ConstantTimeCompare(existing, rootPublicKey) == 1 {
			return nil
		}
		return ErrConflict
	}
	return w.append(witnessRecord{EventType: "register_root", AccountID: accountID, RootPublicKey: append([]byte(nil), rootPublicKey...)})
}

// RegisterAccountRootAttested durably records the accepted bootstrap event.
// The HTTP layer must verify the issuer and first-device signatures before
// calling this method.
func (w *FileWitness) RegisterAccountRootAttested(accountID string, rootPublicKey ed25519.PublicKey, eventID string, attestationDigest [32]byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return ErrWitnessClosed
	}
	if w.poisoned {
		return ErrWitnessPoisoned
	}
	if !validOpaque(accountID) || !validOpaque(eventID) || len(rootPublicKey) != ed25519.PublicKeySize || attestationDigest == ([32]byte{}) {
		return ErrInvalid
	}
	w.memory.mu.RLock()
	existing, exists := w.memory.roots[accountID]
	binding, alreadyBound := w.memory.bindings[accountID]
	eventAccount, eventUsed := w.memory.eventAccounts[eventID]
	w.memory.mu.RUnlock()
	if eventUsed && eventAccount != accountID {
		return ErrConflict
	}
	if exists && subtle.ConstantTimeCompare(existing, rootPublicKey) != 1 {
		return ErrConflict
	}
	if alreadyBound {
		if binding.eventID == eventID && subtle.ConstantTimeCompare(binding.digest[:], attestationDigest[:]) == 1 {
			return nil
		}
		return ErrConflict
	}
	if exists {
		return w.append(witnessRecord{EventType: "attest_root", AccountID: accountID, BootstrapEventID: eventID, AttestationDigest: append([]byte(nil), attestationDigest[:]...)})
	}
	return w.append(witnessRecord{EventType: "register_root", AccountID: accountID, RootPublicKey: append([]byte(nil), rootPublicKey...), BootstrapEventID: eventID, AttestationDigest: append([]byte(nil), attestationDigest[:]...)})
}

func (w *FileWitness) RegisterAccountRootAttestedContext(ctx context.Context, accountID string, rootPublicKey ed25519.PublicKey, eventID string, attestationDigest [32]byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return w.RegisterAccountRootAttested(accountID, rootPublicKey, eventID, attestationDigest)
}

func (w *FileWitness) AppendEnvelope(accountID string, version uint64, canonicalPayload, rootSignature []byte) error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return ErrWitnessClosed
	}
	if w.poisoned {
		return ErrWitnessPoisoned
	}
	if !validOpaque(accountID) || version == 0 || len(canonicalPayload) == 0 || len(canonicalPayload) > 16*1024 || len(rootSignature) != ed25519.SignatureSize {
		return ErrInvalid
	}
	payloadAccount, payloadVersion, ok := parseEnvelopePayload(canonicalPayload)
	if !ok || payloadAccount != accountID || payloadVersion != version {
		return ErrInvalid
	}
	w.memory.mu.RLock()
	rootPublicKey, registered := w.memory.roots[accountID]
	current, exists := w.memory.heads[accountID]
	w.memory.mu.RUnlock()
	if !registered {
		return ErrNotRegistered
	}
	if !ed25519.Verify(rootPublicKey, canonicalPayload, rootSignature) {
		return ErrInvalid
	}
	digest := sha256.Sum256(canonicalPayload)
	if exists {
		if version == current.version {
			if subtle.ConstantTimeCompare(digest[:], current.digest[:]) == 1 {
				return nil
			}
			return ErrConflict
		}
		if current.version == ^uint64(0) || version != current.version+1 {
			return ErrRollback
		}
	} else if version != 1 {
		return ErrRollback
	}
	return w.append(witnessRecord{
		EventType: "append_envelope", AccountID: accountID, EnvelopeVersion: version,
		CanonicalPayload: append([]byte(nil), canonicalPayload...), RootSignature: append([]byte(nil), rootSignature...),
	})
}

func (w *FileWitness) AppendEnvelopeContext(ctx context.Context, accountID string, version uint64, canonicalPayload, rootSignature []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return w.AppendEnvelope(accountID, version, canonicalPayload, rootSignature)
}

func (w *FileWitness) LatestCheckpoint(accountID string, nonce, rootSignature []byte) (Checkpoint, error) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.closed {
		return Checkpoint{}, ErrWitnessClosed
	}
	if w.poisoned {
		return Checkpoint{}, ErrWitnessPoisoned
	}
	return w.memory.LatestCheckpoint(accountID, nonce, rootSignature)
}

func (w *FileWitness) LatestCheckpointContext(ctx context.Context, accountID string, nonce, rootSignature []byte) (Checkpoint, error) {
	if err := ctx.Err(); err != nil {
		return Checkpoint{}, err
	}
	return w.LatestCheckpoint(accountID, nonce, rootSignature)
}

func (w *FileWitness) PublicKey() ed25519.PublicKey { return w.memory.PublicKey() }

func (w *FileWitness) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.closed {
		return nil
	}
	w.closed = true
	return w.closeFiles()
}

func (w *FileWitness) closeFiles() error {
	var first error
	if w.memory != nil {
		w.memory.mu.Lock()
		for i := range w.memory.privateKey {
			w.memory.privateKey[i] = 0
		}
		w.memory.privateKey = nil
		w.memory.mu.Unlock()
	}
	if w.file != nil {
		if err := w.file.Sync(); err != nil && first == nil {
			first = fmt.Errorf("sync witness log on close: %w", err)
		}
		if err := w.file.Close(); err != nil && first == nil {
			first = fmt.Errorf("close witness log: %w", err)
		}
		w.file = nil
	}
	if w.lockFile != nil {
		if err := syscall.Flock(int(w.lockFile.Fd()), syscall.LOCK_UN); err != nil && first == nil {
			first = fmt.Errorf("unlock witness log: %w", err)
		}
		if err := w.lockFile.Close(); err != nil && first == nil {
			first = fmt.Errorf("close witness lock: %w", err)
		}
		w.lockFile = nil
	}
	return first
}

func witnessRecordSigningPayload(record witnessRecord) ([]byte, error) {
	record.EventSignature = nil
	body, err := json.Marshal(record)
	if err != nil {
		return nil, err
	}
	payload := make([]byte, 0, len(witnessRecordDomain)+len(body))
	payload = append(payload, witnessRecordDomain...)
	payload = append(payload, body...)
	return payload, nil
}

func writeFull(writer io.Writer, value []byte) error {
	for len(value) > 0 {
		n, err := writer.Write(value)
		if err != nil {
			return err
		}
		if n <= 0 {
			return io.ErrShortWrite
		}
		value = value[n:]
	}
	return nil
}

func chainedRecordHash(previous [32]byte, body []byte) [32]byte {
	h := sha256.New()
	_, _ = h.Write(previous[:])
	_, _ = h.Write(body)
	var result [32]byte
	copy(result[:], h.Sum(nil))
	return result
}

func syncDirectory(directory string) error {
	dir, err := os.Open(directory)
	if err != nil {
		return fmt.Errorf("open witness directory for sync: %w", err)
	}
	defer dir.Close()
	if err := dir.Sync(); err != nil {
		return fmt.Errorf("sync witness directory: %w", err)
	}
	return nil
}
