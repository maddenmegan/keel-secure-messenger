package witnessmerkle

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"database/sql"
	"errors"
	"fmt"
	"math"
	"math/bits"
	"time"
)

var ErrNoTreeHead = errors.New("Witness transparency tree head not found")

// witnessMerkleTransactionLockID serializes the single global log in a
// dedicated Witness database without requiring broad table-level UPDATE
// privileges merely to take PostgreSQL row locks.
const witnessMerkleTransactionLockID int64 = 823945719126

// SQLLog persists RFC 9162-style Merkle leaves, perfect subtrees, the compact
// frontier and signed tree heads in a dedicated PostgreSQL database. The
// schema is installed by recoverywitness.MigrateSQLWitness.
//
// AppendTx must run in the same transaction as insertion of the corresponding
// Witness event. Call LockTx before allocating an event_sequence so the global
// tree order follows the database event order even when different accounts
// append concurrently.
type SQLLog struct {
	db     *sql.DB
	logID  string
	keyID  string
	signer crypto.Signer
	now    func() time.Time
}

// NewSQLLog constructs a durable transparency log backed by a PostgreSQL
// connection pool. signer must be an Ed25519 crypto.Signer; KMS/HSM adapters
// can implement crypto.Signer without exporting the private key.
func NewSQLLog(db *sql.DB, logID, keyID string, signer crypto.Signer, now func() time.Time) (*SQLLog, error) {
	if db == nil || !validID(logID) || !validID(keyID) || signer == nil {
		return nil, ErrInvalidTreeHead
	}
	publicKey, ok := signer.Public().(ed25519.PublicKey)
	if !ok || len(publicKey) != ed25519.PublicKeySize {
		return nil, ErrInvalidTreeHead
	}
	if now == nil {
		now = time.Now
	}
	return &SQLLog{db: db, logID: logID, keyID: keyID, signer: signer, now: now}, nil
}

// LockTx creates the initial empty log row if needed and obtains the global
// transaction-level advisory lock. The lock must be taken before inserting a
// Witness event to preserve a single total order across accounts and service
// instances without requiring table-level UPDATE solely for row locking.
func (l *SQLLog) LockTx(ctx context.Context, tx *sql.Tx) error {
	if tx == nil {
		return ErrInvalidTree
	}
	var locked int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM (SELECT pg_advisory_xact_lock($1)) AS witness_merkle_lock`, witnessMerkleTransactionLockID).Scan(&locked); err != nil || locked != 1 {
		if err == nil {
			err = errors.New("Witness Merkle transaction lock was not acquired")
		}
		return fmt.Errorf("lock Witness Merkle transaction: %w", err)
	}
	emptyRoot := EmptyRoot()
	if _, err := tx.ExecContext(ctx, `INSERT INTO public.keel_witness_merkle_state
		(log_id, tree_size, root_hash) VALUES ($1, 0, $2) ON CONFLICT (log_id) DO NOTHING`, l.logID, emptyRoot[:]); err != nil {
		return fmt.Errorf("initialize Witness Merkle state: %w", err)
	}
	var size int64
	var root []byte
	if err := tx.QueryRowContext(ctx, `SELECT tree_size, root_hash FROM public.keel_witness_merkle_state
		WHERE log_id = $1`, l.logID).Scan(&size, &root); err != nil {
		return fmt.Errorf("read Witness Merkle state under transaction lock: %w", err)
	}
	if size < 0 || len(root) != HashSize {
		return ErrInvalidTree
	}
	return nil
}

// LockReadTx acquires a shared transaction-level advisory lock on the log.
// Callers that also read account-level state (for example checkpoint issuance)
// must acquire this before account reads, matching append lock order. Using
// advisory locks permits a runtime role with column-scoped UPDATE grants only.
func (l *SQLLog) LockReadTx(ctx context.Context, tx *sql.Tx) error {
	if tx == nil {
		return ErrInvalidTree
	}
	var locked int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM (SELECT pg_advisory_xact_lock_shared($1)) AS witness_merkle_read_lock`, witnessMerkleTransactionLockID).Scan(&locked); err != nil || locked != 1 {
		if err == nil {
			err = errors.New("Witness Merkle shared transaction lock was not acquired")
		}
		return fmt.Errorf("lock Witness Merkle state for read: %w", err)
	}
	var size int64
	var root []byte
	if err := tx.QueryRowContext(ctx, `SELECT tree_size, root_hash FROM public.keel_witness_merkle_state
		WHERE log_id = $1`, l.logID).Scan(&size, &root); err != nil {
		return fmt.Errorf("read Witness Merkle state under shared transaction lock: %w", err)
	}
	if size < 0 || len(root) != HashSize {
		return ErrInvalidTree
	}
	return nil
}

// AppendTx adds one canonical event leaf and signs/stores the resulting tree
// head. eventSequence is the BIGSERIAL event identifier assigned by the
// Witness event table. It obtains the same transaction-level global lock used
// by LockTx, participates in tx and never commits it.
func (l *SQLLog) AppendTx(ctx context.Context, tx *sql.Tx, eventSequence uint64, leafData []byte) (SignedTreeHead, error) {
	if tx == nil || eventSequence == 0 || eventSequence > math.MaxInt64 || len(leafData) == 0 || len(leafData) > 32<<10 {
		return SignedTreeHead{}, ErrInvalidTree
	}
	var locked int
	if err := tx.QueryRowContext(ctx, `SELECT 1 FROM (SELECT pg_advisory_xact_lock($1)) AS witness_merkle_append_lock`, witnessMerkleTransactionLockID).Scan(&locked); err != nil || locked != 1 {
		if err == nil {
			err = errors.New("Witness Merkle append transaction lock was not acquired")
		}
		return SignedTreeHead{}, fmt.Errorf("lock Witness Merkle append: %w", err)
	}
	var size int64
	var storedRoot []byte
	if err := tx.QueryRowContext(ctx, `SELECT tree_size, root_hash FROM public.keel_witness_merkle_state
		WHERE log_id = $1`, l.logID).Scan(&size, &storedRoot); err != nil {
		return SignedTreeHead{}, fmt.Errorf("read Witness Merkle state under append lock: %w", err)
	}
	if size < 0 || size == math.MaxInt64 || len(storedRoot) != HashSize {
		return SignedTreeHead{}, ErrInvalidTree
	}
	index := uint64(size)
	if index > 0 {
		var previousEventSequence int64
		if err := tx.QueryRowContext(ctx, `SELECT event_sequence FROM public.keel_witness_merkle_leaves
			WHERE log_id = $1 AND leaf_index = $2`, l.logID, size-1).Scan(&previousEventSequence); err != nil {
			return SignedTreeHead{}, fmt.Errorf("read preceding Witness Merkle event sequence: %w", err)
		}
		if int64(eventSequence) <= previousEventSequence {
			return SignedTreeHead{}, ErrInvalidTree
		}
	}
	leafHash := LeafHash(leafData)
	if _, err := tx.ExecContext(ctx, `INSERT INTO public.keel_witness_merkle_leaves
		(log_id, leaf_index, event_sequence, leaf_data, leaf_hash)
		VALUES ($1, $2, $3, $4, $5)`, l.logID, size, int64(eventSequence), leafData, leafHash[:]); err != nil {
		return SignedTreeHead{}, fmt.Errorf("insert Witness Merkle leaf: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO public.keel_witness_merkle_nodes
		(log_id, level, node_index, node_hash) VALUES ($1, 0, $2, $3)`, l.logID, size, leafHash[:]); err != nil {
		return SignedTreeHead{}, fmt.Errorf("insert Witness Merkle leaf node: %w", err)
	}

	carry := leafHash
	level := uint(0)
	for ((index >> level) & 1) == 1 {
		var leftBytes []byte
		if err := tx.QueryRowContext(ctx, `SELECT node_hash FROM public.keel_witness_merkle_frontier
			WHERE log_id = $1 AND level = $2`, l.logID, int16(level)).Scan(&leftBytes); err != nil {
			return SignedTreeHead{}, fmt.Errorf("read Witness Merkle frontier level %d: %w", level, err)
		}
		if len(leftBytes) != HashSize || level >= 63 {
			return SignedTreeHead{}, ErrInvalidTree
		}
		var left Hash
		copy(left[:], leftBytes)
		carry = NodeHash(left, carry)
		if _, err := tx.ExecContext(ctx, `DELETE FROM public.keel_witness_merkle_frontier
			WHERE log_id = $1 AND level = $2`, l.logID, int16(level)); err != nil {
			return SignedTreeHead{}, fmt.Errorf("consume Witness Merkle frontier level %d: %w", level, err)
		}
		parentIndex := index >> (level + 1)
		if _, err := tx.ExecContext(ctx, `INSERT INTO public.keel_witness_merkle_nodes
			(log_id, level, node_index, node_hash) VALUES ($1, $2, $3, $4)`, l.logID, int16(level+1), int64(parentIndex), carry[:]); err != nil {
			return SignedTreeHead{}, fmt.Errorf("insert Witness Merkle parent node: %w", err)
		}
		level++
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO public.keel_witness_merkle_frontier
		(log_id, level, node_hash) VALUES ($1, $2, $3)`, l.logID, int16(level), carry[:]); err != nil {
		return SignedTreeHead{}, fmt.Errorf("store Witness Merkle frontier: %w", err)
	}

	root, err := frontierRootTx(ctx, tx, l.logID)
	if err != nil {
		return SignedTreeHead{}, err
	}
	newSize := index + 1
	if _, err := tx.ExecContext(ctx, `UPDATE public.keel_witness_merkle_state
		SET tree_size = $2, root_hash = $3, updated_at = now() WHERE log_id = $1`, l.logID, int64(newSize), root[:]); err != nil {
		return SignedTreeHead{}, fmt.Errorf("update Witness Merkle state: %w", err)
	}
	head, err := SignTreeHead(l.signer, l.logID, l.keyID, newSize, l.now().UTC(), root)
	if err != nil {
		return SignedTreeHead{}, fmt.Errorf("sign Witness Merkle tree head: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO public.keel_witness_merkle_heads
		(log_id, tree_size, root_hash, key_id, signed_at, signature)
		VALUES ($1, $2, $3, $4, $5, $6)`, l.logID, int64(head.TreeSize), head.RootHash[:], head.KeyID, head.Timestamp, head.Signature); err != nil {
		return SignedTreeHead{}, fmt.Errorf("persist signed Witness Merkle tree head: %w", err)
	}
	return head, nil
}

// LatestTreeHead returns the newest persisted signed tree head.
func (l *SQLLog) LatestTreeHead(ctx context.Context) (SignedTreeHead, error) {
	return l.treeHeadAt(ctx, l.db, 0, true)
}

// TreeHeadAt returns a previously signed tree head at an exact tree size.
func (l *SQLLog) TreeHeadAt(ctx context.Context, treeSize uint64) (SignedTreeHead, error) {
	if treeSize == 0 {
		return SignedTreeHead{LogID: l.logID, KeyID: l.keyID, TreeSize: 0, Timestamp: time.Time{}, RootHash: EmptyRoot()}, nil
	}
	if treeSize > math.MaxInt64 {
		return SignedTreeHead{}, ErrTreeSizeOutOfRange
	}
	return l.treeHeadAt(ctx, l.db, int64(treeSize), false)
}

// InclusionResult carries the canonical event bytes, their hash, a minimal
// audit path and the exact signed tree head that commits to them.
type InclusionResult struct {
	TreeHead SignedTreeHead
	Index    uint64
	LeafData []byte
	LeafHash Hash
	Proof    []Hash
}

// ConsistencyResult proves that NewHead extends OldHead. OldSize zero uses the
// well-defined empty-tree root and has no separately signed old head.
type ConsistencyResult struct {
	OldSize uint64
	OldRoot Hash
	OldHead *SignedTreeHead
	NewHead SignedTreeHead
	Proof   []Hash
}

// InclusionProof returns the minimal proof for index under a previously
// persisted tree head of treeSize.
func (l *SQLLog) InclusionProof(ctx context.Context, treeSize, index uint64) (InclusionResult, error) {
	if treeSize == 0 || index >= treeSize || treeSize > math.MaxInt64 || index > math.MaxInt64 {
		return InclusionResult{}, ErrIndexOutOfRange
	}
	tx, err := l.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return InclusionResult{}, fmt.Errorf("begin Witness Merkle inclusion read: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	head, err := l.treeHeadAt(ctx, tx, int64(treeSize), false)
	if err != nil {
		return InclusionResult{}, err
	}
	var leafData, leafHashBytes []byte
	if err := tx.QueryRowContext(ctx, `SELECT leaf_data, leaf_hash FROM public.keel_witness_merkle_leaves
		WHERE log_id = $1 AND leaf_index = $2`, l.logID, int64(index)).Scan(&leafData, &leafHashBytes); err != nil {
		return InclusionResult{}, fmt.Errorf("read Witness Merkle leaf: %w", err)
	}
	if len(leafHashBytes) != HashSize {
		return InclusionResult{}, ErrInvalidProof
	}
	leafHash := LeafHash(leafData)
	if !equalHashBytes(leafHash, leafHashBytes) {
		return InclusionResult{}, ErrInvalidProof
	}
	proof, err := l.inclusionPath(ctx, tx, 0, treeSize, index)
	if err != nil {
		return InclusionResult{}, err
	}
	if !VerifyInclusion(leafHash, index, treeSize, proof, head.RootHash) {
		return InclusionResult{}, ErrInvalidProof
	}
	if err := tx.Commit(); err != nil {
		return InclusionResult{}, fmt.Errorf("commit Witness Merkle inclusion read: %w", err)
	}
	return InclusionResult{TreeHead: head, Index: index, LeafData: append([]byte(nil), leafData...), LeafHash: leafHash, Proof: proof}, nil
}

// ConsistencyProof returns the RFC 9162 consistency proof from oldSize to
// newSize. The method rejects future sizes and verifies its own result before
// returning it.
func (l *SQLLog) ConsistencyProof(ctx context.Context, oldSize, newSize uint64) (ConsistencyResult, error) {
	if oldSize > newSize || newSize > math.MaxInt64 {
		return ConsistencyResult{}, ErrTreeSizeOutOfRange
	}
	if newSize == 0 {
		return ConsistencyResult{}, ErrNoTreeHead
	}
	tx, err := l.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return ConsistencyResult{}, fmt.Errorf("begin Witness Merkle consistency read: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var oldRoot Hash
	var oldHead *SignedTreeHead
	if oldSize == 0 {
		oldRoot = EmptyRoot()
	} else {
		head, err := l.treeHeadAt(ctx, tx, int64(oldSize), false)
		if err != nil {
			return ConsistencyResult{}, err
		}
		oldRoot = head.RootHash
		oldHead = &head
	}
	var newHead SignedTreeHead
	if newSize == 0 {
		newHead = SignedTreeHead{LogID: l.logID, KeyID: l.keyID, TreeSize: 0, RootHash: EmptyRoot()}
	} else {
		newHead, err = l.treeHeadAt(ctx, tx, int64(newSize), false)
		if err != nil {
			return ConsistencyResult{}, err
		}
	}
	var proof []Hash
	if oldSize != 0 {
		proof, err = l.consistencySubproof(ctx, tx, oldSize, 0, newSize, true)
		if err != nil {
			return ConsistencyResult{}, err
		}
	}
	if !VerifyConsistency(oldSize, newSize, oldRoot, newHead.RootHash, proof) {
		return ConsistencyResult{}, ErrInvalidProof
	}
	if err := tx.Commit(); err != nil {
		return ConsistencyResult{}, fmt.Errorf("commit Witness Merkle consistency read: %w", err)
	}
	return ConsistencyResult{OldSize: oldSize, OldRoot: oldRoot, OldHead: oldHead, NewHead: newHead, Proof: proof}, nil
}

type sqlQueryer interface {
	QueryRowContext(context.Context, string, ...any) *sql.Row
}

func (l *SQLLog) treeHeadAt(ctx context.Context, q sqlQueryer, treeSize int64, latest bool) (SignedTreeHead, error) {
	var head SignedTreeHead
	var root, signature []byte
	var timestamp time.Time
	var query string
	var args []any
	if latest {
		query = `SELECT tree_size, root_hash, key_id, signed_at, signature FROM public.keel_witness_merkle_heads
			WHERE log_id = $1 ORDER BY tree_size DESC LIMIT 1`
		args = []any{l.logID}
	} else {
		query = `SELECT tree_size, root_hash, key_id, signed_at, signature FROM public.keel_witness_merkle_heads
			WHERE log_id = $1 AND tree_size = $2`
		args = []any{l.logID, treeSize}
	}
	if err := q.QueryRowContext(ctx, query, args...).Scan(&head.TreeSize, &root, &head.KeyID, &timestamp, &signature); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return SignedTreeHead{}, ErrNoTreeHead
		}
		return SignedTreeHead{}, fmt.Errorf("read signed Witness Merkle tree head: %w", err)
	}
	if len(root) != HashSize || len(signature) != ed25519.SignatureSize {
		return SignedTreeHead{}, ErrInvalidTreeHead
	}
	head.LogID = l.logID
	head.Timestamp = timestamp.UTC()
	copy(head.RootHash[:], root)
	head.Signature = append([]byte(nil), signature...)
	if head.KeyID == "" || head.TreeSize == 0 {
		return SignedTreeHead{}, ErrInvalidTreeHead
	}
	return head, nil
}

func (l *SQLLog) inclusionPath(ctx context.Context, q sqlQueryer, start, size, index uint64) ([]Hash, error) {
	if size == 1 {
		return nil, nil
	}
	k := largestPowerOfTwoLess(size)
	if index < k {
		path, err := l.inclusionPath(ctx, q, start, k, index)
		if err != nil {
			return nil, err
		}
		sibling, err := l.treeHashRange(ctx, q, start+k, size-k)
		if err != nil {
			return nil, err
		}
		return append(path, sibling), nil
	}
	path, err := l.inclusionPath(ctx, q, start+k, size-k, index-k)
	if err != nil {
		return nil, err
	}
	sibling, err := l.treeHashRange(ctx, q, start, k)
	if err != nil {
		return nil, err
	}
	return append(path, sibling), nil
}

func (l *SQLLog) consistencySubproof(ctx context.Context, q sqlQueryer, oldSize, start, size uint64, complete bool) ([]Hash, error) {
	if oldSize == size {
		if complete {
			return nil, nil
		}
		hash, err := l.treeHashRange(ctx, q, start, size)
		if err != nil {
			return nil, err
		}
		return []Hash{hash}, nil
	}
	k := largestPowerOfTwoLess(size)
	if oldSize <= k {
		proof, err := l.consistencySubproof(ctx, q, oldSize, start, k, complete)
		if err != nil {
			return nil, err
		}
		right, err := l.treeHashRange(ctx, q, start+k, size-k)
		if err != nil {
			return nil, err
		}
		return append(proof, right), nil
	}
	proof, err := l.consistencySubproof(ctx, q, oldSize-k, start+k, size-k, false)
	if err != nil {
		return nil, err
	}
	left, err := l.treeHashRange(ctx, q, start, k)
	if err != nil {
		return nil, err
	}
	return append(proof, left), nil
}

func (l *SQLLog) treeHashRange(ctx context.Context, q sqlQueryer, start, size uint64) (Hash, error) {
	if size == 0 || start > math.MaxInt64 || size > math.MaxInt64 || start+size < start || size-1 > uint64(math.MaxInt64)-start {
		return Hash{}, ErrInvalidTree
	}
	if size&(size-1) == 0 {
		level := uint(bits.TrailingZeros64(size))
		nodeIndex := start >> level
		var value []byte
		if err := q.QueryRowContext(ctx, `SELECT node_hash FROM public.keel_witness_merkle_nodes
			WHERE log_id = $1 AND level = $2 AND node_index = $3`, l.logID, int16(level), int64(nodeIndex)).Scan(&value); err != nil {
			return Hash{}, fmt.Errorf("read Witness Merkle perfect subtree: %w", err)
		}
		if len(value) != HashSize {
			return Hash{}, ErrInvalidProof
		}
		var result Hash
		copy(result[:], value)
		return result, nil
	}
	k := largestPowerOfTwoLess(size)
	left, err := l.treeHashRange(ctx, q, start, k)
	if err != nil {
		return Hash{}, err
	}
	right, err := l.treeHashRange(ctx, q, start+k, size-k)
	if err != nil {
		return Hash{}, err
	}
	return NodeHash(left, right), nil
}

func frontierRootTx(ctx context.Context, tx *sql.Tx, logID string) (Hash, error) {
	rows, err := tx.QueryContext(ctx, `SELECT level, node_hash FROM public.keel_witness_merkle_frontier
		WHERE log_id = $1 ORDER BY level ASC`, logID)
	if err != nil {
		return Hash{}, fmt.Errorf("read Witness Merkle frontier: %w", err)
	}
	defer rows.Close()
	var root Hash
	found := false
	previousLevel := int16(-1)
	for rows.Next() {
		var level int16
		var value []byte
		if err := rows.Scan(&level, &value); err != nil {
			return Hash{}, fmt.Errorf("scan Witness Merkle frontier: %w", err)
		}
		if level < 0 || level > 62 || level <= previousLevel || len(value) != HashSize {
			return Hash{}, ErrInvalidTree
		}
		var hash Hash
		copy(hash[:], value)
		if !found {
			root = hash
			found = true
		} else {
			root = NodeHash(hash, root)
		}
		previousLevel = level
	}
	if err := rows.Err(); err != nil {
		return Hash{}, fmt.Errorf("iterate Witness Merkle frontier: %w", err)
	}
	if !found {
		return Hash{}, ErrInvalidTree
	}
	return root, nil
}

func equalHashBytes(hash Hash, value []byte) bool {
	if len(value) != HashSize {
		return false
	}
	var other Hash
	copy(other[:], value)
	return hash == other
}

func largestPowerOfTwoLess(size uint64) uint64 {
	// A zero result is a safe sentinel for the degenerate size <= 1 case.
	// Recursive consistency proofs handle the empty prefix before calling
	// this helper; the guard prevents unsigned underflow if a future caller
	// violates that precondition.
	if size <= 1 {
		return 0
	}
	return uint64(1) << (bits.Len64(size-1) - 1)
}

// VerifyStoredState checks that the persisted frontier, leaf count, state root
// and newest signed tree head agree. It is intended for readiness/startup and
// recovery diagnostics, not for every HTTP request.
func (l *SQLLog) VerifyStoredState(ctx context.Context) error {
	tx, err := l.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true, Isolation: sql.LevelRepeatableRead})
	if err != nil {
		return fmt.Errorf("begin Witness Merkle state verification: %w", err)
	}
	defer func() { _ = tx.Rollback() }()
	var size int64
	var stateRootBytes []byte
	if err := tx.QueryRowContext(ctx, `SELECT tree_size, root_hash FROM public.keel_witness_merkle_state WHERE log_id = $1`, l.logID).Scan(&size, &stateRootBytes); err != nil {
		return fmt.Errorf("read Witness Merkle state for verification: %w", err)
	}
	if size < 0 || len(stateRootBytes) != HashSize {
		return ErrInvalidTree
	}
	var stateRoot Hash
	copy(stateRoot[:], stateRootBytes)
	var leafCount int64
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM public.keel_witness_merkle_leaves WHERE log_id = $1`, l.logID).Scan(&leafCount); err != nil {
		return fmt.Errorf("count Witness Merkle leaves: %w", err)
	}
	if leafCount != size {
		return ErrInvalidTree
	}
	if size > 0 {
		var minIndex, maxIndex int64
		if err := tx.QueryRowContext(ctx, `SELECT min(leaf_index), max(leaf_index) FROM public.keel_witness_merkle_leaves WHERE log_id = $1`, l.logID).Scan(&minIndex, &maxIndex); err != nil {
			return fmt.Errorf("verify Witness Merkle leaf index range: %w", err)
		}
		if minIndex != 0 || maxIndex != size-1 {
			return ErrInvalidTree
		}
	}
	if size == 0 {
		if stateRoot != EmptyRoot() {
			return ErrInvalidTree
		}
		var frontierCount, headCount int64
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM public.keel_witness_merkle_frontier WHERE log_id = $1`, l.logID).Scan(&frontierCount); err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM public.keel_witness_merkle_heads WHERE log_id = $1`, l.logID).Scan(&headCount); err != nil {
			return err
		}
		if frontierCount != 0 || headCount != 0 {
			return ErrInvalidTree
		}
		return tx.Commit()
	}
	frontierRoot, err := frontierRootTx(ctx, tx, l.logID)
	if err != nil || frontierRoot != stateRoot {
		return ErrInvalidTree
	}
	frontierRows, err := tx.QueryContext(ctx, `SELECT level FROM public.keel_witness_merkle_frontier WHERE log_id = $1 ORDER BY level ASC`, l.logID)
	if err != nil {
		return fmt.Errorf("read Witness Merkle frontier levels: %w", err)
	}
	var actualLevels []uint
	for frontierRows.Next() {
		var level int16
		if err := frontierRows.Scan(&level); err != nil {
			_ = frontierRows.Close()
			return err
		}
		if level < 0 || level > 62 {
			_ = frontierRows.Close()
			return ErrInvalidTree
		}
		actualLevels = append(actualLevels, uint(level))
	}
	if err := frontierRows.Err(); err != nil {
		_ = frontierRows.Close()
		return err
	}
	_ = frontierRows.Close()
	var expectedLevels []uint
	for level := uint(0); level < 63; level++ {
		if (uint64(size)>>level)&1 == 1 {
			expectedLevels = append(expectedLevels, level)
		}
	}
	if len(actualLevels) != len(expectedLevels) {
		return ErrInvalidTree
	}
	for i := range actualLevels {
		if actualLevels[i] != expectedLevels[i] {
			return ErrInvalidTree
		}
	}
	head, err := l.treeHeadAt(ctx, tx, size, false)
	if err != nil {
		return err
	}
	publicKey, ok := l.signer.Public().(ed25519.PublicKey)
	if !ok || VerifyTreeHead(head, publicKey, l.logID, l.keyID, l.now().UTC(), 0) != nil || head.RootHash != stateRoot {
		return ErrInvalidTreeHead
	}
	return tx.Commit()
}
