package org.keel.messenger.crypto;

import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.X509EncodedKeySpec;
import java.security.interfaces.ECPublicKey;
import java.util.Base64;
import java.util.regex.Pattern;

/**
 * Canonical wire payloads shared with the Go recovery API.
 *
 * This class contains formatting and input validation only; it does not
 * implement any cryptographic primitive.
 */
public final class RootRecoveryPayload {
    private static final Pattern OPAQUE_ID = Pattern.compile("^[A-Za-z0-9_-]{8,80}$");
    private static final int CHALLENGE_BYTES = 32;
    private static final int ED25519_PUBLIC_KEY_BYTES = 32;
    private static final int MIN_P256_SPKI_BYTES = 64;
    private static final int MAX_P256_SPKI_BYTES = 256;

    private RootRecoveryPayload() { }

    /**
     * Builds the exact UTF-8 message verified by backend/internal/httpapi.
     * Lines are LF-separated and the payload has no trailing newline.
     */
    public static byte[] buildEnrollmentV2(
            String accountId,
            String challengeId,
            String deviceId,
            byte[] deviceSigningPublicKeyDer,
            byte[] challengeBytes
    ) {
        requireOpaqueId(accountId, "account ID");
        requireOpaqueId(challengeId, "challenge ID");
        requireOpaqueId(deviceId, "device ID");
        validateP256SubjectPublicKeyInfo(deviceSigningPublicKeyDer);
        if (challengeBytes == null || challengeBytes.length != CHALLENGE_BYTES) {
            throw new IllegalArgumentException("Recovery challenge must contain exactly 32 bytes.");
        }

        String payload = String.join("\n",
                "KEEL-ROOT-RECOVERY-ENROLL-V2",
                accountId,
                challengeId,
                deviceId,
                base64Url(deviceSigningPublicKeyDer),
                base64Url(challengeBytes));
        return payload.getBytes(StandardCharsets.UTF_8);
    }

    /** Builds the exact initial account-bootstrap binding payload (protocol v2). */
    public static byte[] buildBootstrapV2(
            String canonicalUsername,
            String deviceId,
            byte[] deviceSigningPublicKeyDer,
            byte[] accountRootSigningPublicKey
    ) {
        if (canonicalUsername == null
                || !canonicalUsername.matches("^[a-z0-9][a-z0-9._-]{2,31}$")) {
            throw new IllegalArgumentException("Username must be canonical lowercase ASCII.");
        }
        requireOpaqueId(deviceId, "device ID");
        validateP256SubjectPublicKeyInfo(deviceSigningPublicKeyDer);
        if (accountRootSigningPublicKey == null
                || accountRootSigningPublicKey.length != ED25519_PUBLIC_KEY_BYTES) {
            throw new IllegalArgumentException("Account root Ed25519 public key must contain exactly 32 bytes.");
        }
        String payload = String.join("\n",
                "KEEL-DEVICE-BOOTSTRAP-V2",
                canonicalUsername,
                deviceId,
                base64Url(deviceSigningPublicKeyDer),
                base64Url(accountRootSigningPublicKey));
        return payload.getBytes(StandardCharsets.UTF_8);
    }

    public static String base64Url(byte[] value) {
        if (value == null) throw new IllegalArgumentException("Value is required.");
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
    }


    private static void validateP256SubjectPublicKeyInfo(byte[] encoded) {
        if (encoded == null || encoded.length < MIN_P256_SPKI_BYTES
                || encoded.length > MAX_P256_SPKI_BYTES) {
            throw new IllegalArgumentException("Device signing public key must be a bounded DER SubjectPublicKeyInfo value.");
        }
        try {
            KeyFactory keyFactory = KeyFactory.getInstance("EC");
            Object decoded = keyFactory.generatePublic(new X509EncodedKeySpec(encoded));
            if (!(decoded instanceof ECPublicKey)) {
                throw new IllegalArgumentException("Device signing public key is not an EC public key.");
            }
            ECParameterSpec actual = ((ECPublicKey) decoded).getParams();
            AlgorithmParameters parameters = AlgorithmParameters.getInstance("EC");
            parameters.init(new ECGenParameterSpec("secp256r1"));
            ECParameterSpec expected = parameters.getParameterSpec(ECParameterSpec.class);
            if (actual == null
                    || !expected.getCurve().equals(actual.getCurve())
                    || !expected.getGenerator().equals(actual.getGenerator())
                    || !expected.getOrder().equals(actual.getOrder())
                    || expected.getCofactor() != actual.getCofactor()) {
                throw new IllegalArgumentException("Device signing public key must use NIST P-256.");
            }
        } catch (IllegalArgumentException invalid) {
            throw invalid;
        } catch (Exception invalidEncoding) {
            throw new IllegalArgumentException("Device signing public key is not valid P-256 SubjectPublicKeyInfo DER.", invalidEncoding);
        }
    }

    private static void requireOpaqueId(String value, String label) {
        if (value == null || !OPAQUE_ID.matcher(value).matches()) {
            throw new IllegalArgumentException(label + " has an invalid format.");
        }
    }
}
