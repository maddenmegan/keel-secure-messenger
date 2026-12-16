package org.keel.messenger.crypto;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.regex.Pattern;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * Encrypts only the Archive Root Key for one local device using an AES key
 * supplied by Android Keystore. The account-root signing seed is deliberately
 * excluded from this device-local envelope and remains recovery-only.
 */
public final class DeviceArchiveKeyEnvelopeCrypto {
    private static final byte[] MAGIC = new byte[] {'K', 'A', 'K', 'E'};
    private static final byte FORMAT_VERSION = 1;
    private static final int ARCHIVE_KEY_BYTES = 32;
    private static final int NONCE_BYTES = 12;
    private static final int TAG_BITS = 128;
    private static final int CIPHERTEXT_BYTES = ARCHIVE_KEY_BYTES + TAG_BITS / 8;
    private static final int HEADER_BYTES = MAGIC.length + 1 + 4 + NONCE_BYTES + 2;
    private static final Pattern IDENTIFIER = Pattern.compile("^[A-Za-z0-9_-]{1,128}$");

    private DeviceArchiveKeyEnvelopeCrypto() { }

    public static byte[] wrap(
            String accountId,
            String deviceId,
            int keyVersion,
            byte[] archiveRootKey,
            SecretKey deviceWrappingKey,
            SecureRandom random
    ) throws GeneralSecurityException {
        validate(accountId, deviceId, keyVersion, archiveRootKey, deviceWrappingKey, random);
        byte[] nonce = new byte[NONCE_BYTES];
        byte[] ciphertext = null;
        random.nextBytes(nonce);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, deviceWrappingKey, new GCMParameterSpec(TAG_BITS, nonce));
            cipher.updateAAD(aad(accountId, deviceId, keyVersion));
            ciphertext = cipher.doFinal(archiveRootKey);
            ByteBuffer output = ByteBuffer.allocate(HEADER_BYTES + ciphertext.length).order(ByteOrder.BIG_ENDIAN);
            output.put(MAGIC);
            output.put(FORMAT_VERSION);
            output.putInt(keyVersion);
            output.put(nonce);
            output.putShort((short) ciphertext.length);
            output.put(ciphertext);
            return output.array();
        } finally {
            wipe(nonce);
            wipe(ciphertext);
        }
    }

    public static byte[] unwrap(
            String accountId,
            String deviceId,
            int expectedKeyVersion,
            byte[] encoded,
            SecretKey deviceWrappingKey
    ) throws GeneralSecurityException {
        validateIdentifiers(accountId, deviceId);
        if (expectedKeyVersion < 1) throw new IllegalArgumentException("Key version must be positive.");
        if (deviceWrappingKey == null) throw new IllegalArgumentException("Device wrapping key is required.");
        if (encoded == null || encoded.length != HEADER_BYTES + CIPHERTEXT_BYTES) {
            throw new IllegalArgumentException("Device archive-key envelope has an invalid size.");
        }

        ByteBuffer input = ByteBuffer.wrap(encoded).order(ByteOrder.BIG_ENDIAN);
        byte[] magic = new byte[MAGIC.length];
        byte[] nonce = new byte[NONCE_BYTES];
        byte[] ciphertext = null;
        byte[] plaintext = null;
        try {
            input.get(magic);
            if (!Arrays.equals(magic, MAGIC)) throw new IllegalArgumentException("Device archive-key magic is invalid.");
            if (input.get() != FORMAT_VERSION) throw new IllegalArgumentException("Device archive-key format is unsupported.");
            int keyVersion = input.getInt();
            if (keyVersion != expectedKeyVersion) throw new IllegalArgumentException("Device archive-key version mismatch.");
            input.get(nonce);
            int ciphertextLength = Short.toUnsignedInt(input.getShort());
            if (ciphertextLength != CIPHERTEXT_BYTES || input.remaining() != ciphertextLength) {
                throw new IllegalArgumentException("Device archive-key fields are invalid.");
            }
            ciphertext = new byte[ciphertextLength];
            input.get(ciphertext);
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, deviceWrappingKey, new GCMParameterSpec(TAG_BITS, nonce));
            cipher.updateAAD(aad(accountId, deviceId, expectedKeyVersion));
            plaintext = cipher.doFinal(ciphertext);
            if (plaintext.length != ARCHIVE_KEY_BYTES) {
                throw new GeneralSecurityException("Decrypted archive key has invalid size.");
            }
            return plaintext.clone();
        } finally {
            wipe(magic);
            wipe(nonce);
            wipe(ciphertext);
            wipe(plaintext);
        }
    }

    /** Returns a strictly validated key version without decrypting the payload. */
    public static int keyVersion(byte[] encoded) {
        if (encoded == null || encoded.length != HEADER_BYTES + CIPHERTEXT_BYTES) {
            throw new IllegalArgumentException("Device archive-key envelope has an invalid size.");
        }
        ByteBuffer input = ByteBuffer.wrap(encoded).order(ByteOrder.BIG_ENDIAN);
        byte[] magic = new byte[MAGIC.length];
        try {
            input.get(magic);
            if (!Arrays.equals(magic, MAGIC)) throw new IllegalArgumentException("Device archive-key magic is invalid.");
            if (input.get() != FORMAT_VERSION) throw new IllegalArgumentException("Device archive-key format is unsupported.");
            int keyVersion = input.getInt();
            input.position(input.position() + NONCE_BYTES);
            int ciphertextLength = Short.toUnsignedInt(input.getShort());
            if (keyVersion < 1 || ciphertextLength != CIPHERTEXT_BYTES || input.remaining() != ciphertextLength) {
                throw new IllegalArgumentException("Device archive-key fields are invalid.");
            }
            return keyVersion;
        } finally {
            wipe(magic);
        }
    }

    private static void validate(
            String accountId,
            String deviceId,
            int keyVersion,
            byte[] archiveRootKey,
            SecretKey deviceWrappingKey,
            SecureRandom random
    ) {
        validateIdentifiers(accountId, deviceId);
        if (keyVersion < 1) throw new IllegalArgumentException("Key version must be positive.");
        if (archiveRootKey == null || archiveRootKey.length != ARCHIVE_KEY_BYTES) {
            throw new IllegalArgumentException("Archive Root Key must be exactly 32 bytes.");
        }
        if (deviceWrappingKey == null) throw new IllegalArgumentException("Device wrapping key is required.");
        if (random == null) throw new IllegalArgumentException("SecureRandom is required.");
    }

    private static void validateIdentifiers(String accountId, String deviceId) {
        if (accountId == null || !IDENTIFIER.matcher(accountId).matches()) {
            throw new IllegalArgumentException("Account ID has an invalid format.");
        }
        if (deviceId == null || !IDENTIFIER.matcher(deviceId).matches()) {
            throw new IllegalArgumentException("Device ID has an invalid format.");
        }
    }

    private static byte[] aad(String accountId, String deviceId, int keyVersion) {
        byte[] account = accountId.getBytes(StandardCharsets.UTF_8);
        byte[] device = deviceId.getBytes(StandardCharsets.UTF_8);
        ByteBuffer output = ByteBuffer.allocate(MAGIC.length + 1 + 4 + 2 + account.length + 2 + device.length)
                .order(ByteOrder.BIG_ENDIAN);
        output.put(MAGIC);
        output.put(FORMAT_VERSION);
        output.putInt(keyVersion);
        output.putShort((short) account.length);
        output.put(account);
        output.putShort((short) device.length);
        output.put(device);
        return output.array();
    }

    private static void wipe(byte[] value) {
        if (value != null) Arrays.fill(value, (byte) 0);
    }
}
