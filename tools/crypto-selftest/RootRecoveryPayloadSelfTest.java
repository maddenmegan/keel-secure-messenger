package org.keel.messenger.crypto;

import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;

/** Standalone JDK tests for canonical root-recovery payloads and RFC 8032 interoperability. */
public final class RootRecoveryPayloadSelfTest {
    private static int passed;

    public static void main(String[] args) throws Exception {
        testRootRecoveryPayloadMatchesGoWireFormat();
        testBootstrapPayloadMatchesGoWireFormat();
        testPayloadRejectsAmbiguousIdentifiers();
        testRfc8032Ed25519ProviderInteroperability();
        System.out.println("Root recovery payload self-test: " + passed + " checks passed.");
    }

    private static void testRootRecoveryPayloadMatchesGoWireFormat() throws Exception {
        byte[] deviceKey = generateP256PublicKeyDer();
        byte[] fullChallenge = new byte[32];
        fullChallenge[0] = 0x01;
        fullChallenge[1] = 0x02;
        fullChallenge[2] = 0x03;
        String expected = "KEEL-ROOT-RECOVERY-ENROLL-V2\nacct_123\nchallenge_123\ndevice_123\n"
                + RootRecoveryPayload.base64Url(deviceKey) + "\n"
                + RootRecoveryPayload.base64Url(fullChallenge);
        String actual = new String(RootRecoveryPayload.buildEnrollmentV2(
                "acct_123", "challenge_123", "device_123", deviceKey, fullChallenge),
                StandardCharsets.UTF_8);
        check(expected.equals(actual), "root-recovery payload uses exact LF-separated Go wire format");
    }

    private static void testBootstrapPayloadMatchesGoWireFormat() throws Exception {
        byte[] deviceKey = generateP256PublicKeyDer();
        byte[] rootKey = new byte[32];
        String expected = "KEEL-DEVICE-BOOTSTRAP-V2\nuser.name-1\ndevice_123\n"
                + RootRecoveryPayload.base64Url(deviceKey) + "\n"
                + RootRecoveryPayload.base64Url(rootKey);
        String actual = new String(RootRecoveryPayload.buildBootstrapV2(
                "user.name-1", "device_123", deviceKey, rootKey), StandardCharsets.UTF_8);
        check(expected.equals(actual), "bootstrap v2 payload matches backend wire contract");
    }

    private static void testPayloadRejectsAmbiguousIdentifiers() throws Exception {
        byte[] deviceKey = generateP256PublicKeyDer();
        expectIllegalArgument(() -> RootRecoveryPayload.buildEnrollmentV2(
                "acct_123\\nother", "challenge_123", "device_123", deviceKey, new byte[32]),
                "newline in account ID is rejected");
        expectIllegalArgument(() -> RootRecoveryPayload.buildEnrollmentV2(
                "acct_123", "challenge_123", "device_123", deviceKey, new byte[31]),
                "truncated challenge is rejected");
        expectIllegalArgument(() -> RootRecoveryPayload.buildBootstrapV2(
                "User_Name", "device_123", deviceKey, new byte[32]),
                "non-canonical username is rejected");
        expectIllegalArgument(() -> RootRecoveryPayload.buildEnrollmentV2(
                "acct_123", "bad", "device_123", deviceKey, new byte[32]),
                "short challenge identifier is rejected");
    }

    private static void testRfc8032Ed25519ProviderInteroperability() throws Exception {
        byte[] seed = hex("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        byte[] publicKey = hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a");
        byte[] expectedSignature = hex("e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                + "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b");
        byte[] pkcs8Prefix = hex("302e020100300506032b657004220420");
        byte[] x509Prefix = hex("302a300506032b6570032100");
        byte[] privateEncoded = concat(pkcs8Prefix, seed);
        byte[] publicEncoded = concat(x509Prefix, publicKey);
        try {
            KeyFactory factory = KeyFactory.getInstance("Ed25519");
            var privateKey = factory.generatePrivate(new PKCS8EncodedKeySpec(privateEncoded));
            var decodedPublic = factory.generatePublic(new X509EncodedKeySpec(publicEncoded));
            Signature signer = Signature.getInstance("Ed25519");
            signer.initSign(privateKey);
            byte[] actualSignature = signer.sign();
            check(Arrays.equals(expectedSignature, actualSignature), "JDK Ed25519 RFC 8032 vector matches");
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(decodedPublic);
            check(verifier.verify(expectedSignature), "JDK Ed25519 verifies RFC 8032 signature");
            Arrays.fill(actualSignature, (byte) 0);
        } finally {
            Arrays.fill(seed, (byte) 0);
            Arrays.fill(privateEncoded, (byte) 0);
        }
    }

    private static byte[] generateP256PublicKeyDer() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair().getPublic().getEncoded();
    }

    private static byte[] concat(byte[] left, byte[] right) {
        byte[] result = Arrays.copyOf(left, left.length + right.length);
        System.arraycopy(right, 0, result, left.length, right.length);
        return result;
    }

    private static byte[] hex(String value) {
        byte[] result = new byte[value.length() / 2];
        for (int i = 0; i < result.length; i++) {
            result[i] = (byte) Integer.parseInt(value.substring(i * 2, i * 2 + 2), 16);
        }
        return result;
    }

    private static void expectIllegalArgument(Runnable action, String name) {
        try {
            action.run();
        } catch (IllegalArgumentException expected) {
            check(true, name);
            return;
        }
        check(false, name);
    }

    private static void check(boolean value, String name) {
        if (!value) throw new AssertionError(name);
        passed++;
    }
}
