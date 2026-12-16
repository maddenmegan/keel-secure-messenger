package org.keel.messenger.crypto;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.regex.Pattern;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;

/**
 * Client-side zero-knowledge recovery envelope.
 *
 * The server stores only salt, nonce, suite metadata and ciphertext. The
 * 32-byte recovery secret must remain on the user's device / offline Recovery
 * Kit and must never be sent to the backend. The secret is high entropy, not a
 * password; HKDF-SHA-256 is used for domain-separated key derivation.
 *
 * This class uses standard JCA AES-GCM and Bouncy Castle LTS's HKDF-SHA-256
 * implementation. It does not implement a messaging protocol or word-list codec.
 */
public final class RecoveryEnvelopeCrypto {
    public static final String ENVELOPE_SUITE = "AES-256-GCM";
    public static final String KDF_SUITE = "HKDF-SHA-256";
    public static final int RECOVERY_SECRET_BYTES = 32;
    public static final int SALT_BYTES = 32;
    public static final int NONCE_BYTES = 12;
    public static final int TAG_BITS = 128;
    private static final int TAG_BYTES = TAG_BITS / 8;
    private static final byte FORMAT_VERSION = 1;
    private static final byte[] MAGIC = new byte[] {'K', 'R', 'E', 'L'};
    private static final byte[] HKDF_INFO = "KEEL/ACCOUNT-RECOVERY-ENVELOPE/KEK/V1".getBytes(StandardCharsets.US_ASCII);
    private static final Pattern ACCOUNT_ID = Pattern.compile("^[A-Za-z0-9_-]{1,128}$");
    private static final int BUNDLE_BYTES = 8 + 1 + 32 + 32;
    private static final int FIXED_HEADER_BYTES = MAGIC.length + 1 + 4 + SALT_BYTES + NONCE_BYTES + 2;

    private RecoveryEnvelopeCrypto() { }

    /** Creates 256 bits of fresh recovery entropy. The caller must show/save it securely. */
    public static byte[] newRecoverySecret(SecureRandom random) {
        if (random == null) throw new IllegalArgumentException("SecureRandom is required.");
        byte[] secret = new byte[RECOVERY_SECRET_BYTES];
        random.nextBytes(secret);
        return secret;
    }

    /**
     * Wraps the account key bundle. The returned envelope is safe to upload as
     * public metadata plus ciphertext; the recovery secret is never included.
     */
    public static Envelope wrap(
            String accountId,
            int keyVersion,
            AccountRecoveryKeyBundle bundle,
            byte[] recoverySecret,
            SecureRandom random
    ) throws GeneralSecurityException {
        validateContext(accountId, keyVersion, bundle, recoverySecret, random);

        byte[] salt = new byte[SALT_BYTES];
        byte[] nonce = new byte[NONCE_BYTES];
        byte[] wrappingKey = null;
        byte[] plaintext = null;
        byte[] ciphertext = null;
        random.nextBytes(salt);
        random.nextBytes(nonce);
        try {
            wrappingKey = hkdfSha256(recoverySecret, salt, HKDF_INFO, 32);
            plaintext = bundle.encode();
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(wrappingKey, "AES"),
                    new GCMParameterSpec(TAG_BITS, nonce));
            cipher.updateAAD(aad(accountId, keyVersion));
            ciphertext = cipher.doFinal(plaintext);
            return new Envelope(keyVersion, salt, nonce, ciphertext);
        } finally {
            wipe(wrappingKey);
            wipe(plaintext);
            wipe(ciphertext);
            // salt and nonce are public envelope fields and are copied into Envelope.
            wipe(salt);
            wipe(nonce);
        }
    }

    /** Unwraps only when account identity, key version, and GCM authentication match. */
    public static AccountRecoveryKeyBundle unwrap(
            String accountId,
            int expectedKeyVersion,
            Envelope envelope,
            byte[] recoverySecret
    ) throws GeneralSecurityException {
        validateAccountId(accountId);
        if (expectedKeyVersion < 1) throw new IllegalArgumentException("Key version must be positive.");
        if (envelope == null || envelope.keyVersion() != expectedKeyVersion) {
            throw new IllegalArgumentException("Recovery envelope key version does not match the expected version.");
        }
        validateRecoverySecret(recoverySecret);

        byte[] salt = envelope.salt();
        byte[] nonce = envelope.nonce();
        byte[] ciphertext = envelope.ciphertext();
        byte[] wrappingKey = null;
        byte[] plaintext = null;
        try {
            wrappingKey = hkdfSha256(recoverySecret, salt, HKDF_INFO, 32);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(wrappingKey, "AES"),
                    new GCMParameterSpec(TAG_BITS, nonce));
            cipher.updateAAD(aad(accountId, expectedKeyVersion));
            plaintext = cipher.doFinal(ciphertext);
            if (plaintext.length != BUNDLE_BYTES) {
                throw new GeneralSecurityException("Recovered account key bundle has an invalid size.");
            }
            return AccountRecoveryKeyBundle.fromEncoded(plaintext);
        } catch (AEADBadTagException badTag) {
            throw badTag;
        } finally {
            wipe(salt);
            wipe(nonce);
            wipe(ciphertext);
            wipe(wrappingKey);
            wipe(plaintext);
        }
    }

    private static void validateContext(
            String accountId,
            int keyVersion,
            AccountRecoveryKeyBundle bundle,
            byte[] recoverySecret,
            SecureRandom random
    ) {
        validateAccountId(accountId);
        if (keyVersion < 1) throw new IllegalArgumentException("Key version must be positive.");
        if (bundle == null) throw new IllegalArgumentException("Account key bundle is required.");
        validateRecoverySecret(recoverySecret);
        if (random == null) throw new IllegalArgumentException("SecureRandom is required.");
    }

    private static void validateAccountId(String accountId) {
        if (accountId == null || !ACCOUNT_ID.matcher(accountId).matches()) {
            throw new IllegalArgumentException("Account ID has an invalid format.");
        }
    }

    private static void validateRecoverySecret(byte[] recoverySecret) {
        if (recoverySecret == null || recoverySecret.length != RECOVERY_SECRET_BYTES) {
            throw new IllegalArgumentException("Recovery secret must be exactly 32 bytes.");
        }
    }

    private static byte[] aad(String accountId, int keyVersion) {
        byte[] account = accountId.getBytes(StandardCharsets.UTF_8);
        ByteBuffer buffer = ByteBuffer.allocate(4 + 1 + 4 + 2 + account.length).order(ByteOrder.BIG_ENDIAN);
        buffer.put(MAGIC);
        buffer.put(FORMAT_VERSION);
        buffer.putInt(keyVersion);
        buffer.putShort((short) account.length);
        buffer.put(account);
        return buffer.array();
    }

    static byte[] hkdfSha256(byte[] inputKeyMaterial, byte[] salt, byte[] info, int length)
            throws GeneralSecurityException {
        if (inputKeyMaterial == null || inputKeyMaterial.length == 0
                || salt == null || info == null) {
            throw new IllegalArgumentException("HKDF input key material, salt and info are required.");
        }
        if (length < 1 || length > 255 * 32) {
            throw new IllegalArgumentException("Invalid HKDF output length.");
        }
        byte[] output = new byte[length];
        try {
            HKDFBytesGenerator hkdf = new HKDFBytesGenerator(new SHA256Digest());
            hkdf.init(new HKDFParameters(inputKeyMaterial, salt, info));
            hkdf.generateBytes(output, 0, output.length);
            return output;
        } catch (RuntimeException failure) {
            wipe(output);
            throw failure;
        }
    }

    private static void wipe(byte[] value) {
        if (value != null) Arrays.fill(value, (byte) 0);
    }

    /** Immutable, defensive-copy envelope fields for the API/storage contract. */
    public static final class Envelope {
        private final int keyVersion;
        private final byte[] salt;
        private final byte[] nonce;
        private final byte[] ciphertext;

        public Envelope(int keyVersion, byte[] salt, byte[] nonce, byte[] ciphertext) {
            if (keyVersion < 1) throw new IllegalArgumentException("Key version must be positive.");
            if (salt == null || salt.length != SALT_BYTES) throw new IllegalArgumentException("Invalid recovery salt.");
            if (nonce == null || nonce.length != NONCE_BYTES) throw new IllegalArgumentException("Invalid recovery nonce.");
            if (ciphertext == null || ciphertext.length != BUNDLE_BYTES + TAG_BYTES) throw new IllegalArgumentException("Invalid wrapped key bundle.");
            this.keyVersion = keyVersion;
            this.salt = salt.clone();
            this.nonce = nonce.clone();
            this.ciphertext = ciphertext.clone();
        }

        public int keyVersion() { return keyVersion; }
        public byte[] salt() { return salt.clone(); }
        public byte[] nonce() { return nonce.clone(); }
        public byte[] ciphertext() { return ciphertext.clone(); }

        /** Binary representation for backup/export. Backend APIs should store fields separately. */
        public byte[] encode() {
            ByteBuffer output = ByteBuffer.allocate(FIXED_HEADER_BYTES + ciphertext.length).order(ByteOrder.BIG_ENDIAN);
            output.put(MAGIC);
            output.put(FORMAT_VERSION);
            output.putInt(keyVersion);
            output.put(salt);
            output.put(nonce);
            output.putShort((short) ciphertext.length);
            output.put(ciphertext);
            return output.array();
        }

        public static Envelope decode(byte[] encoded) {
            if (encoded == null || encoded.length != FIXED_HEADER_BYTES + BUNDLE_BYTES + TAG_BYTES) {
                throw new IllegalArgumentException("Recovery envelope has an invalid size.");
            }
            ByteBuffer input = ByteBuffer.wrap(encoded).order(ByteOrder.BIG_ENDIAN);
            byte[] magic = new byte[MAGIC.length];
            input.get(magic);
            if (!Arrays.equals(magic, MAGIC)) throw new IllegalArgumentException("Recovery envelope magic is invalid.");
            if (input.get() != FORMAT_VERSION) throw new IllegalArgumentException("Recovery envelope version is unsupported.");
            int keyVersion = input.getInt();
            byte[] salt = new byte[SALT_BYTES];
            byte[] nonce = new byte[NONCE_BYTES];
            input.get(salt);
            input.get(nonce);
            int ciphertextLength = Short.toUnsignedInt(input.getShort());
            if (keyVersion < 1 || ciphertextLength != BUNDLE_BYTES + TAG_BYTES || input.remaining() != ciphertextLength) {
                wipe(salt);
                wipe(nonce);
                throw new IllegalArgumentException("Recovery envelope fields are invalid.");
            }
            byte[] ciphertext = new byte[ciphertextLength];
            input.get(ciphertext);
            try {
                return new Envelope(keyVersion, salt, nonce, ciphertext);
            } finally {
                wipe(magic);
                wipe(salt);
                wipe(nonce);
                wipe(ciphertext);
            }
        }
    }
}
