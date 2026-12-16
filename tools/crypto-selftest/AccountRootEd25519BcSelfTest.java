package org.keel.messenger.crypto;

import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;

/** Standalone adapter smoke test. Build with an explicit Bouncy Castle JAR. */
public final class AccountRootEd25519BcSelfTest {
    private static int passed;

    public static void main(String[] args) throws Exception {
        testRfc8032Vector();
        testRecoverySignatureAndContextBinding();
        testRecoveryEnvelopeUploadAuthorization();
        testRecoveryEnvelopeCrossLanguageGoldenVector();
        testRejectsInvalidInputs();
        System.out.println("Bouncy Castle root signer self-test: " + passed + " checks passed.");
    }

    private static void testRfc8032Vector() throws Exception {
        byte[] seed = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        byte[] expectedPublic = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        byte[] expectedSignature = hex(
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                        + "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
        check(Arrays.equals(expectedPublic, AccountRootEd25519.derivePublicKey(seed)),
                "derive public key matches RFC 8032 vector");

        Ed25519PrivateKeyParameters privateKey = new Ed25519PrivateKeyParameters(seed, 0);
        Ed25519Signer signer = new Ed25519Signer();
        signer.init(true, privateKey);
        byte[] actualSignature = signer.generateSignature();
        check(Arrays.equals(expectedSignature, actualSignature), "empty-message signature matches RFC 8032 vector");
        signer.reset();
        AccountRootEd25519.clear(seed);
    }

    private static void testRecoverySignatureAndContextBinding() throws Exception {
        byte[] seed = new byte[32];
        new SecureRandom().nextBytes(seed);
        byte[] publicKey = AccountRootEd25519.derivePublicKey(seed);
        byte[] deviceKey = generateP256PublicKeyDer();
        byte[] challenge = new byte[32];
        new SecureRandom().nextBytes(challenge);
        byte[] signature = AccountRootEd25519.signRecoveryEnrollmentV2(
                seed, "acct_alpha", "challenge_alpha", "device_alpha", deviceKey, challenge);
        check(AccountRootEd25519.verifyRecoveryEnrollmentV2(
                publicKey, signature, "acct_alpha", "challenge_alpha", "device_alpha", deviceKey, challenge),
                "recovery signature verifies");
        check(!AccountRootEd25519.verifyRecoveryEnrollmentV2(
                publicKey, signature, "acct_beta", "challenge_alpha", "device_alpha", deviceKey, challenge),
                "signature rejects changed account");
        check(!AccountRootEd25519.verifyRecoveryEnrollmentV2(
                publicKey, signature, "acct_alpha", "challenge_beta", "device_alpha", deviceKey, challenge),
                "signature rejects changed challenge ID");
        check(!AccountRootEd25519.verifyRecoveryEnrollmentV2(
                publicKey, signature, "acct_alpha", "challenge_alpha", "device_beta", deviceKey, challenge),
                "signature rejects changed device ID");
        byte[] modified = signature.clone();
        modified[0] ^= 1;
        check(!AccountRootEd25519.verifyRecoveryEnrollmentV2(
                publicKey, modified, "acct_alpha", "challenge_alpha", "device_alpha", deviceKey, challenge),
                "signature rejects tampering");
        AccountRootEd25519.clear(seed);
    }

    private static void testRecoveryEnvelopeUploadAuthorization() throws Exception {
        byte[] seed = new byte[32];
        new SecureRandom().nextBytes(seed);
        byte[] publicKey = AccountRootEd25519.derivePublicKey(seed);
        byte[] salt = new byte[32];
        byte[] nonce = new byte[12];
        byte[] ciphertext = new byte[89];
        new SecureRandom().nextBytes(salt);
        new SecureRandom().nextBytes(nonce);
        new SecureRandom().nextBytes(ciphertext);
        RecoveryEnvelopeCrypto.Envelope envelope = new RecoveryEnvelopeCrypto.Envelope(3, salt, nonce, ciphertext);

        byte[] signature = AccountRootEd25519.signRecoveryEnvelopeUploadV1(seed, "acct_alpha", envelope);
        check(AccountRootEd25519.verifyRecoveryEnvelopeUploadV1(publicKey, signature, "acct_alpha", envelope),
                "root signer authorizes recovery envelope upload");
        check(!AccountRootEd25519.verifyRecoveryEnvelopeUploadV1(publicKey, signature, "acct_beta", envelope),
                "envelope signature binds account ID");
        RecoveryEnvelopeCrypto.Envelope changedVersion = new RecoveryEnvelopeCrypto.Envelope(4, salt, nonce, ciphertext);
        check(!AccountRootEd25519.verifyRecoveryEnvelopeUploadV1(publicKey, signature, "acct_alpha", changedVersion),
                "envelope signature binds key version");
        byte[] changedCiphertext = ciphertext.clone();
        changedCiphertext[0] ^= 1;
        RecoveryEnvelopeCrypto.Envelope changedCipher = new RecoveryEnvelopeCrypto.Envelope(3, salt, nonce, changedCiphertext);
        check(!AccountRootEd25519.verifyRecoveryEnvelopeUploadV1(publicKey, signature, "acct_alpha", changedCipher),
                "envelope signature binds ciphertext digest");

        String payload = new String(RecoveryEnvelopeUploadPayload.buildV1("acct_alpha", envelope),
                java.nio.charset.StandardCharsets.UTF_8);
        check(payload.startsWith("KEEL-RECOVERY-ENVELOPE-UPLOAD-V1\nacct_alpha\n3\nAES-256-GCM\nHKDF-SHA-256\n"),
                "canonical upload payload has Go-compatible domain and metadata order");
        byte[] wrongSignature = signature.clone();
        wrongSignature[0] ^= 1;
        check(!AccountRootEd25519.verifyRecoveryEnvelopeUploadV1(publicKey, wrongSignature, "acct_alpha", envelope),
                "envelope signature rejects tampering");
        AccountRootEd25519.clear(seed);
    }

    private static void testRecoveryEnvelopeCrossLanguageGoldenVector() throws Exception {
        byte[] salt = sequence(32, 0);
        byte[] nonce = sequence(12, 32);
        byte[] ciphertext = sequence(89, 0);
        RecoveryEnvelopeCrypto.Envelope envelope = new RecoveryEnvelopeCrypto.Envelope(3, salt, nonce, ciphertext);
        String expectedPayload = "KEEL-RECOVERY-ENVELOPE-UPLOAD-V1\nacct_vector\n3\nAES-256-GCM\nHKDF-SHA-256\n"
                + "eyJmb3JtYXRfdmVyc2lvbiI6MSwiaGtkZl9pbmZvIjoiS0VFTC9BQ0NPVU5ULVJFQ09WRVJZLUVOVkVMT1BFL0tFSy9WMSJ9\n"
                + "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8\nICEiIyQlJicoKSor\n"
                + "fRl4plrJTbvNxi49gYUCmf4Vfdm3vZ4BsXAVYhDSgVo";
        byte[] payload = RecoveryEnvelopeUploadPayload.buildV1("acct_vector", envelope);
        check(expectedPayload.equals(new String(payload, java.nio.charset.StandardCharsets.UTF_8)),
                "Android upload-signature payload matches shared Go golden vector");

        byte[] seed = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        byte[] publicKey = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        byte[] expectedSignature = hex("d523c78f0b0f08ad9212535739d83c18d8d17f052b42ed34a5e2de5ead250e1a"
                + "a720ec952924bf8270877509df7204a8bac5a5134d8283168e6b71dec6c8f00b");
        byte[] actualSignature = AccountRootEd25519.signRecoveryEnvelopeUploadV1(seed, "acct_vector", envelope);
        check(Arrays.equals(expectedSignature, actualSignature), "Ed25519 upload signature matches RFC 8032-compatible golden vector");
        check(AccountRootEd25519.verifyRecoveryEnvelopeUploadV1(publicKey, actualSignature, "acct_vector", envelope),
                "golden upload signature verifies with expected account root public key");
        AccountRootEd25519.clear(seed);
    }

    private static byte[] sequence(int length, int start) {
        byte[] result = new byte[length];
        for (int i = 0; i < length; i++) result[i] = (byte) (start + i);
        return result;
    }

    private static void testRejectsInvalidInputs() throws Exception {
        byte[] validKey = generateP256PublicKeyDer();
        expectIllegal(() -> AccountRootEd25519.derivePublicKey(new byte[31]), "rejects short seed");
        expectIllegal(() -> AccountRootEd25519.signRecoveryEnrollmentV2(
                new byte[32], "acct_alpha\nattacker", "challenge_alpha", "device_alpha", validKey, new byte[32]),
                "rejects newline injection in account ID");
        expectIllegal(() -> AccountRootEd25519.signRecoveryEnrollmentV2(
                new byte[32], "acct_alpha", "challenge_alpha", "device_alpha", validKey, new byte[31]),
                "rejects short challenge");
        check(!AccountRootEd25519.verifyRecoveryEnrollmentV2(
                new byte[31], new byte[64], "acct_alpha", "challenge_alpha", "device_alpha", validKey, new byte[32]),
                "rejects wrong public-key length");
    }

    private static byte[] generateP256PublicKeyDer() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair().getPublic().getEncoded();
    }

    private static void expectIllegal(ThrowingRunnable callback, String description) throws Exception {
        try {
            callback.run();
        } catch (IllegalArgumentException expected) {
            check(true, description);
            return;
        }
        throw new AssertionError(description);
    }

    @FunctionalInterface
    private interface ThrowingRunnable {
        void run() throws Exception;
    }

    private static void check(boolean condition, String description) {
        if (!condition) throw new AssertionError(description);
        passed++;
    }

    private static byte[] hex(String value) {
        byte[] result = new byte[value.length() / 2];
        for (int i = 0; i < result.length; i++) {
            result[i] = (byte) Integer.parseInt(value.substring(2 * i, 2 * i + 2), 16);
        }
        return result;
    }
}
