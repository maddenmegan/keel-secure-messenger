package org.keel.messenger.crypto;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.security.SecureRandom;
import java.nio.charset.StandardCharsets;
import org.junit.Test;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;

public final class AccountRootEd25519Test {
    private static final byte[] RFC8032_SEED = hex(
            "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
    private static final byte[] RFC8032_PUBLIC = hex(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
    private static final byte[] RFC8032_EMPTY_MESSAGE_SIGNATURE = hex(
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                    + "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");

    @Test
    public void derivesAndSignsRfc8032TestVector() throws Exception {
        byte[] derived = AccountRootEd25519.derivePublicKey(RFC8032_SEED);
        assertArrayEquals("raw public key must match RFC 8032 test vector", RFC8032_PUBLIC, derived);
        Ed25519PrivateKeyParameters privateKey = new Ed25519PrivateKeyParameters(RFC8032_SEED, 0);
        Ed25519Signer signer = new Ed25519Signer();
        signer.init(true, privateKey);
        byte[] signature = signer.generateSignature();
        assertArrayEquals("signature must match RFC 8032 test vector", RFC8032_EMPTY_MESSAGE_SIGNATURE, signature);
        signer.reset();
        byte[] deviceKey = generateP256PublicKeyDer();
        byte[] challenge = new byte[32];
        byte[] recoverySignature = AccountRootEd25519.signRecoveryEnrollmentV2(
                RFC8032_SEED, "acct_test_123", "challenge_123", "device_test_123", deviceKey, challenge);
        assertTrue(AccountRootEd25519.verifyRecoveryEnrollmentV2(
                RFC8032_PUBLIC, recoverySignature,
                "acct_test_123", "challenge_123", "device_test_123", deviceKey, challenge));
    }

    @Test
    public void recoverySignatureBindsEveryDeviceAndChallengeField() throws Exception {
        byte[] seed = new byte[32];
        new SecureRandom().nextBytes(seed);
        byte[] publicKey = AccountRootEd25519.derivePublicKey(seed);
        byte[] deviceKey = generateP256PublicKeyDer();
        byte[] challenge = new byte[32];
        new SecureRandom().nextBytes(challenge);
        byte[] signature = AccountRootEd25519.signRecoveryEnrollmentV2(
                seed, "acct_alpha", "challenge_alpha", "device_alpha", deviceKey, challenge);

        assertTrue(AccountRootEd25519.verifyRecoveryEnrollmentV2(
                publicKey, signature, "acct_alpha", "challenge_alpha", "device_alpha", deviceKey, challenge));
        assertFalse(AccountRootEd25519.verifyRecoveryEnrollmentV2(
                publicKey, signature, "acct_beta", "challenge_alpha", "device_alpha", deviceKey, challenge));
        assertFalse(AccountRootEd25519.verifyRecoveryEnrollmentV2(
                publicKey, signature, "acct_alpha", "challenge_beta", "device_alpha", deviceKey, challenge));
        assertFalse(AccountRootEd25519.verifyRecoveryEnrollmentV2(
                publicKey, signature, "acct_alpha", "challenge_alpha", "device_beta", deviceKey, challenge));
        byte[] changedDeviceKey = deviceKey.clone();
        changedDeviceKey[0] ^= 1;
        assertFalse("malformed device SPKI must be rejected without throwing",
                AccountRootEd25519.verifyRecoveryEnrollmentV2(
                        publicKey, signature, "acct_alpha", "challenge_alpha", "device_alpha",
                        changedDeviceKey, challenge));
        byte[] changedChallenge = challenge.clone();
        changedChallenge[0] ^= 1;
        assertFalse(AccountRootEd25519.verifyRecoveryEnrollmentV2(
                publicKey, signature, "acct_alpha", "challenge_alpha", "device_alpha", deviceKey, changedChallenge));
        assertFalse("invalid challenge length must be rejected without throwing",
                AccountRootEd25519.verifyRecoveryEnrollmentV2(
                        publicKey, signature, "acct_alpha", "challenge_alpha", "device_alpha",
                        deviceKey, new byte[31]));
        AccountRootEd25519.clear(seed);
    }

    @Test
    public void recoveryEnvelopeUploadPayloadMatchesBackendAndBindsEveryField() throws Exception {
        byte[] seed = new byte[32];
        new SecureRandom().nextBytes(seed);
        byte[] publicKey = AccountRootEd25519.derivePublicKey(seed);
        byte[] salt = new byte[32];
        byte[] nonce = new byte[12];
        byte[] ciphertext = new byte[89];
        new SecureRandom().nextBytes(salt);
        new SecureRandom().nextBytes(nonce);
        new SecureRandom().nextBytes(ciphertext);
        RecoveryEnvelopeCrypto.Envelope envelope = new RecoveryEnvelopeCrypto.Envelope(7, salt, nonce, ciphertext);

        byte[] params = RecoveryEnvelopeUploadPayload.kdfParametersV1();
        byte[] digest = java.security.MessageDigest.getInstance("SHA-256").digest(ciphertext);
        String expected = String.join("\n",
                "KEEL-RECOVERY-ENVELOPE-UPLOAD-V1", "acct_alpha", "7", "AES-256-GCM", "HKDF-SHA-256",
                RecoveryEnvelopeUploadPayload.base64Url(params),
                RecoveryEnvelopeUploadPayload.base64Url(salt),
                RecoveryEnvelopeUploadPayload.base64Url(nonce),
                RecoveryEnvelopeUploadPayload.base64Url(digest));
        byte[] canonical = RecoveryEnvelopeUploadPayload.buildV1("acct_alpha", envelope);
        assertArrayEquals(expected.getBytes(StandardCharsets.UTF_8), canonical);

        byte[] signature = AccountRootEd25519.signRecoveryEnvelopeUploadV1(seed, "acct_alpha", envelope);
        assertTrue(AccountRootEd25519.verifyRecoveryEnvelopeUploadV1(publicKey, signature, "acct_alpha", envelope));
        assertFalse(AccountRootEd25519.verifyRecoveryEnvelopeUploadV1(publicKey, signature, "acct_beta", envelope));
        assertFalse("malformed account id must be rejected without throwing",
                AccountRootEd25519.verifyRecoveryEnvelopeUploadV1(
                        publicKey, signature, "acct_alpha\\nattacker", envelope));
        RecoveryEnvelopeCrypto.Envelope changedVersion = new RecoveryEnvelopeCrypto.Envelope(8, salt, nonce, ciphertext);
        assertFalse(AccountRootEd25519.verifyRecoveryEnvelopeUploadV1(publicKey, signature, "acct_alpha", changedVersion));
        byte[] changedCiphertext = ciphertext.clone();
        changedCiphertext[0] ^= 1;
        RecoveryEnvelopeCrypto.Envelope changedCipher = new RecoveryEnvelopeCrypto.Envelope(7, salt, nonce, changedCiphertext);
        assertFalse(AccountRootEd25519.verifyRecoveryEnvelopeUploadV1(publicKey, signature, "acct_alpha", changedCipher));
        AccountRootEd25519.clear(seed);
    }

    @Test
    public void recoveryEnvelopeUploadMatchesCrossLanguageGoldenVector() throws Exception {
        byte[] salt = sequence(32, 0);
        byte[] nonce = sequence(12, 32);
        byte[] ciphertext = sequence(89, 0);
        RecoveryEnvelopeCrypto.Envelope envelope = new RecoveryEnvelopeCrypto.Envelope(3, salt, nonce, ciphertext);
        String expectedPayload = "KEEL-RECOVERY-ENVELOPE-UPLOAD-V1\nacct_vector\n3\nAES-256-GCM\nHKDF-SHA-256\n"
                + "eyJmb3JtYXRfdmVyc2lvbiI6MSwiaGtkZl9pbmZvIjoiS0VFTC9BQ0NPVU5ULVJFQ09WRVJZLUVOVkVMT1BFL0tFSy9WMSJ9\n"
                + "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\n"
                + "ICEiIyQlJicoKSor\n"
                + "fRl4plrJTbvNxi49gYUCmf4Vfdm3vZ4BsXAVYhDSgVo";
        assertArrayEquals(expectedPayload.getBytes(StandardCharsets.UTF_8),
                RecoveryEnvelopeUploadPayload.buildV1("acct_vector", envelope));

        byte[] seed = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        byte[] publicKey = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        byte[] expectedSignature = hex("d523c78f0b0f08ad9212535739d83c18d8d17f052b42ed34a5e2de5ead250e1a"
                + "a720ec952924bf8270877509df7204a8bac5a5134d8283168e6b71dec6c8f00b");
        byte[] actualSignature = AccountRootEd25519.signRecoveryEnvelopeUploadV1(seed, "acct_vector", envelope);
        assertArrayEquals(expectedSignature, actualSignature);
        assertTrue(AccountRootEd25519.verifyRecoveryEnvelopeUploadV1(publicKey, actualSignature, "acct_vector", envelope));
        AccountRootEd25519.clear(seed);
    }

    @Test
    public void recoveryEnvelopePayloadRejectsAmbiguousAccountIdentifiers() throws Exception {
        RecoveryEnvelopeCrypto.Envelope envelope = new RecoveryEnvelopeCrypto.Envelope(
                1, new byte[32], new byte[12], new byte[89]);
        expectIllegalArgument(() -> RecoveryEnvelopeUploadPayload.buildV1("acct_alpha\nattacker", envelope));
        expectIllegalArgument(() -> RecoveryEnvelopeUploadPayload.buildV1("", envelope));
    }

    @Test
    public void rejectsMalformedInputsBeforeSigning() throws Exception {
        byte[] seed = new byte[32];
        byte[] key = generateP256PublicKeyDer();
        byte[] challenge = new byte[32];
        expectIllegalArgument(() -> AccountRootEd25519.signRecoveryEnrollmentV2(
                new byte[31], "acct_alpha", "challenge_alpha", "device_alpha", key, challenge));
        expectIllegalArgument(() -> AccountRootEd25519.signRecoveryEnrollmentV2(
                seed, "acct_alpha\nattacker", "challenge_alpha", "device_alpha", key, challenge));
        expectIllegalArgument(() -> AccountRootEd25519.signRecoveryEnrollmentV2(
                seed, "acct_alpha", "challenge_alpha", "device_alpha", key, new byte[31]));
    }

    @Test
    public void bootstrapPayloadMatchesBackendWireContract() throws Exception {
        byte[] deviceKey = generateP256PublicKeyDer();
        byte[] rootKey = new byte[32];
        String expected = "KEEL-DEVICE-BOOTSTRAP-V2\nuser.name-1\ndevice_123\n"
                + RootRecoveryPayload.base64Url(deviceKey) + "\n"
                + RootRecoveryPayload.base64Url(rootKey);
        assertArrayEquals(expected.getBytes(java.nio.charset.StandardCharsets.UTF_8),
                RootRecoveryPayload.buildBootstrapV2("user.name-1", "device_123", deviceKey, rootKey));
    }

    private static byte[] sequence(int length, int start) {
        byte[] result = new byte[length];
        for (int i = 0; i < length; i++) result[i] = (byte) (start + i);
        return result;
    }

    private static byte[] generateP256PublicKeyDer() {
        // RFC 5480 SubjectPublicKeyInfo for the standard P-256 generator point.
        // A fixed, provider-independent DER fixture keeps this wire-contract test
        // deterministic across the host JDK and Android-compatible providers.
        return hex("3059301306072a8648ce3d020106082a8648ce3d030107"
                + "034200046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
                + "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5");
    }

    private static void expectIllegalArgument(ThrowingRunnable action) throws Exception {
        try {
            action.run();
        } catch (IllegalArgumentException expected) {
            return;
        }
        throw new AssertionError("Expected IllegalArgumentException");
    }

    private static byte[] hex(String value) {
        byte[] result = new byte[value.length() / 2];
        for (int i = 0; i < result.length; i++) {
            result[i] = (byte) Integer.parseInt(value.substring(i * 2, i * 2 + 2), 16);
        }
        return result;
    }

    @FunctionalInterface
    private interface ThrowingRunnable {
        void run() throws Exception;
    }
}
