package org.keel.messenger.crypto;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.SecureRandom;
import java.util.Arrays;

/**
 * Recovery-only account secrets. Do not persist this full bundle on every trusted
 * device. It is encrypted in the emergency recovery envelope; per-device local
 * storage receives only the Archive Root Key, not the Account Root Signing Seed.
 *
 * The signing seed is an opaque 32-byte Ed25519 seed consumed by the narrow
 * Bouncy Castle LTS adapter. This class does not implement
 * Ed25519 or any other signature algorithm.
 */
public final class AccountRecoveryKeyBundle implements AutoCloseable {
    private static final byte[] MAGIC = new byte[] {
            'K', 'E', 'E', 'L', 'R', 'O', 'O', 'T'
    };
    private static final byte FORMAT_VERSION = 1;
    private static final int SECRET_BYTES = 32;
    private static final int ENCODED_BYTES = MAGIC.length + 1 + SECRET_BYTES + SECRET_BYTES;

    private byte[] accountRootSigningSeed;
    private byte[] archiveRootKey;
    private boolean closed;

    private AccountRecoveryKeyBundle(byte[] signingSeed, byte[] archiveKey) {
        if (signingSeed == null || signingSeed.length != SECRET_BYTES) {
            throw new IllegalArgumentException("Account root signing seed must be 32 bytes.");
        }
        if (archiveKey == null || archiveKey.length != SECRET_BYTES) {
            throw new IllegalArgumentException("Archive root key must be 32 bytes.");
        }
        this.accountRootSigningSeed = signingSeed.clone();
        this.archiveRootKey = archiveKey.clone();
    }

    /** Generates independent 256-bit account-signing and archive-root secrets. */
    public static AccountRecoveryKeyBundle generate(SecureRandom random) {
        if (random == null) throw new IllegalArgumentException("SecureRandom is required.");
        byte[] signingSeed = new byte[SECRET_BYTES];
        byte[] archiveKey = new byte[SECRET_BYTES];
        random.nextBytes(signingSeed);
        random.nextBytes(archiveKey);
        try {
            return new AccountRecoveryKeyBundle(signingSeed, archiveKey);
        } finally {
            wipe(signingSeed);
            wipe(archiveKey);
        }
    }

    public static AccountRecoveryKeyBundle fromEncoded(byte[] encoded) {
        if (encoded == null || encoded.length != ENCODED_BYTES) {
            throw new IllegalArgumentException("Account key bundle has an invalid length.");
        }
        ByteBuffer input = ByteBuffer.wrap(encoded).order(ByteOrder.BIG_ENDIAN);
        byte[] magic = new byte[MAGIC.length];
        input.get(magic);
        if (!Arrays.equals(magic, MAGIC)) {
            throw new IllegalArgumentException("Account key bundle magic is invalid.");
        }
        if (input.get() != FORMAT_VERSION) {
            throw new IllegalArgumentException("Account key bundle version is unsupported.");
        }
        byte[] signingSeed = new byte[SECRET_BYTES];
        byte[] archiveKey = new byte[SECRET_BYTES];
        input.get(signingSeed);
        input.get(archiveKey);
        try {
            return new AccountRecoveryKeyBundle(signingSeed, archiveKey);
        } finally {
            wipe(signingSeed);
            wipe(archiveKey);
            wipe(magic);
        }
    }

    /** Returns a new encoded copy. The caller must wipe it after use. */
    public synchronized byte[] encode() {
        ensureOpen();
        ByteBuffer output = ByteBuffer.allocate(ENCODED_BYTES).order(ByteOrder.BIG_ENDIAN);
        output.put(MAGIC);
        output.put(FORMAT_VERSION);
        output.put(accountRootSigningSeed);
        output.put(archiveRootKey);
        return output.array();
    }

    /** Returns a defensive copy of the account root signing seed. */
    public synchronized byte[] copyAccountRootSigningSeed() {
        ensureOpen();
        return accountRootSigningSeed.clone();
    }

    /** Returns a defensive copy of the archive root key. */
    public synchronized byte[] copyArchiveRootKey() {
        ensureOpen();
        return archiveRootKey.clone();
    }

    @Override
    public synchronized void close() {
        if (closed) return;
        wipe(accountRootSigningSeed);
        wipe(archiveRootKey);
        accountRootSigningSeed = new byte[0];
        archiveRootKey = new byte[0];
        closed = true;
    }

    private void ensureOpen() {
        if (closed) throw new IllegalStateException("Account key bundle has been cleared.");
    }

    private static void wipe(byte[] value) {
        if (value != null) Arrays.fill(value, (byte) 0);
    }
}
