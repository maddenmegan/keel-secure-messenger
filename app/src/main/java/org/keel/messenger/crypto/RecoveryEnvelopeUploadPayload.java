package org.keel.messenger.crypto;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import java.util.regex.Pattern;

/**
 * Canonical Ed25519 authorization payload for uploading or rotating the
 * encrypted account-recovery envelope. The byte format must stay in sync with
 * backend/internal/httpapi.recoveryEnvelopeSigningPayload.
 *
 * Only public envelope metadata and a digest of the ciphertext are signed.
 * The recovery secret and plaintext key bundle never enter this payload.
 */
public final class RecoveryEnvelopeUploadPayload {
    public static final String ENVELOPE_SUITE = "AES-256-GCM";
    public static final String KDF_SUITE = "HKDF-SHA-256";
    private static final Pattern ACCOUNT_ID = Pattern.compile("^[A-Za-z0-9_-]{1,128}$");
    private static final byte[] KDF_PARAMETERS_V1 =
            "{\"format_version\":1,\"hkdf_info\":\"KEEL/ACCOUNT-RECOVERY-ENVELOPE/KEK/V1\"}"
                    .getBytes(StandardCharsets.UTF_8);

    private RecoveryEnvelopeUploadPayload() { }

    /** Returns a copy of the exact JSON bytes expected by the API. */
    public static byte[] kdfParametersV1() {
        return KDF_PARAMETERS_V1.clone();
    }

    /**
     * Builds the exact LF-separated UTF-8 payload verified by the Go API.
     * The supplied envelope must use the current v1 KDF metadata byte-for-byte.
     */
    public static byte[] buildV1(String accountId, RecoveryEnvelopeCrypto.Envelope envelope)
            throws GeneralSecurityException {
        if (accountId == null || !ACCOUNT_ID.matcher(accountId).matches()) {
            throw new IllegalArgumentException("Account ID has an invalid format.");
        }
        if (envelope == null || envelope.keyVersion() < 1 || envelope.keyVersion() > 1_000_000) {
            throw new IllegalArgumentException("A supported recovery envelope is required.");
        }

        byte[] parameters = kdfParametersV1();
        byte[] salt = envelope.salt();
        byte[] nonce = envelope.nonce();
        byte[] ciphertext = envelope.ciphertext();
        byte[] digest = null;
        try {
            if (salt.length != RecoveryEnvelopeCrypto.SALT_BYTES
                    || nonce.length != RecoveryEnvelopeCrypto.NONCE_BYTES
                    || ciphertext.length != 89) {
                throw new IllegalArgumentException("Recovery envelope fields have invalid lengths.");
            }
            digest = MessageDigest.getInstance("SHA-256").digest(ciphertext);
            String payload = String.join("\n",
                    "KEEL-RECOVERY-ENVELOPE-UPLOAD-V1",
                    accountId,
                    Integer.toString(envelope.keyVersion()),
                    ENVELOPE_SUITE,
                    KDF_SUITE,
                    base64Url(parameters),
                    base64Url(salt),
                    base64Url(nonce),
                    base64Url(digest));
            return payload.getBytes(StandardCharsets.UTF_8);
        } finally {
            wipe(parameters);
            wipe(salt);
            wipe(nonce);
            wipe(ciphertext);
            wipe(digest);
        }
    }

    public static String base64Url(byte[] value) {
        if (value == null) throw new IllegalArgumentException("Value is required.");
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
    }

    private static void wipe(byte[] value) {
        if (value != null) Arrays.fill(value, (byte) 0);
    }
}
