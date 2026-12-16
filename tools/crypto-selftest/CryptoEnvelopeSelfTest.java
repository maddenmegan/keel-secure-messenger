package org.keel.messenger.crypto;

import javax.crypto.AEADBadTagException;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;

/** Standalone regression tests for account and device key envelopes (JCA + Bouncy Castle). */
public final class CryptoEnvelopeSelfTest {
    private static int passed;

    public static void main(String[] args) throws Exception {
        testHkdfRfc5869Vector();
        testRecoveryEnvelopeV1GoldenCompatibilityFixture();
        testAccountBundleSerializationRoundTrip();
        testAccountBundleDefensiveCopies();
        testAccountBundleRejectsInvalidFormat();
        testRecoveryEnvelopeRoundTripAndDecode();
        testRecoveryEnvelopeRejectsWrongSecret();
        testRecoveryEnvelopeBindsAccountAndVersion();
        testRecoveryEnvelopeRejectsTampering();
        testRecoveryEnvelopeRejectsMalformedInput();
        testRecoveryEnvelopeDoesNotContainPlaintextSecrets();
        testRecoveryEnvelopeUsesFreshRandomness();
        testRecoveryEnvelopeDefensiveCopies();
        testDeviceEnvelopeRoundTrip();
        testDeviceEnvelopeKeyVersionParsing();
        testDeviceEnvelopeBindsAccountAndDevice();
        testDeviceEnvelopeRejectsTampering();
        testBundleClearsSecretsOnClose();
        System.out.println("Crypto envelope self-test: " + passed + " checks passed.");
    }


    private static void testHkdfRfc5869Vector() throws Exception {
        byte[] ikm = repeated((byte) 0x0b, 22);
        byte[] salt = hex("000102030405060708090a0b0c");
        byte[] info = hex("f0f1f2f3f4f5f6f7f8f9");
        byte[] expected = hex("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865");
        byte[] actual = RecoveryEnvelopeCrypto.hkdfSha256(ikm, salt, info, 42);
        try {
            check(Arrays.equals(expected, actual), "HKDF-SHA-256 RFC 5869 test vector A.1");
        } finally {
            wipe(ikm); wipe(salt); wipe(info); wipe(expected); wipe(actual);
        }
    }

    private static void testRecoveryEnvelopeV1GoldenCompatibilityFixture() throws Exception {
        byte[] encodedBundle = new byte[73];
        byte[] magic = "KEELROOT".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
        System.arraycopy(magic, 0, encodedBundle, 0, magic.length);
        encodedBundle[8] = 1;
        byte[] recoverySecret = new byte[32];
        byte[] deterministicRandomBytes = new byte[44];
        for (int i = 0; i < 32; i++) {
            encodedBundle[9 + i] = (byte) i;
            encodedBundle[41 + i] = (byte) (0x80 + i);
            recoverySecret[i] = (byte) (0x40 + i);
        }
        for (int i = 0; i < deterministicRandomBytes.length; i++) {
            deterministicRandomBytes[i] = (byte) i;
        }
        byte[] expected = hex("4b52454c0100000003000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
                + "202122232425262728292a2b005958d51af545076eb30dcd2d686cc0ddd0e26882aa7f9ae86343a6feb95d333e"
                + "2158381383d445c38ea2983eecc83dc0549758e3a4a26e5b7283bd19b3d542628637df5d29cd331af996d64b303"
                + "e89dc36ac5e65e06903cbe87f");
        try (AccountRecoveryKeyBundle bundle = AccountRecoveryKeyBundle.fromEncoded(encodedBundle)) {
            byte[] actual = RecoveryEnvelopeCrypto.wrap(
                    "acct_golden_01", 3, bundle, recoverySecret,
                    new FixedBytesSecureRandom(deterministicRandomBytes)).encode();
            try {
                check(Arrays.equals(expected, actual),
                        "recovery envelope v1 preserves the pre-provider-switch golden ciphertext fixture");
            } finally {
                wipe(actual);
            }
        } finally {
            wipe(encodedBundle);
            wipe(recoverySecret);
            wipe(deterministicRandomBytes);
            wipe(expected);
            wipe(magic);
        }
    }

    private static final class FixedBytesSecureRandom extends SecureRandom {
        private final byte[] stream;
        private int offset;

        FixedBytesSecureRandom(byte[] stream) {
            this.stream = stream.clone();
        }

        @Override
        public void nextBytes(byte[] bytes) {
            if (bytes == null || offset + bytes.length > stream.length) {
                throw new IllegalStateException("Deterministic random stream exhausted.");
            }
            System.arraycopy(stream, offset, bytes, 0, bytes.length);
            offset += bytes.length;
        }
    }

    private static void testAccountBundleSerializationRoundTrip() {
        SecureRandom random = new SecureRandom();
        try (AccountRecoveryKeyBundle original = AccountRecoveryKeyBundle.generate(random)) {
            byte[] encoded = original.encode();
            try (AccountRecoveryKeyBundle restored = AccountRecoveryKeyBundle.fromEncoded(encoded)) {
                check(Arrays.equals(original.copyAccountRootSigningSeed(), restored.copyAccountRootSigningSeed()),
                        "account root signing seed round-trip");
                check(Arrays.equals(original.copyArchiveRootKey(), restored.copyArchiveRootKey()),
                        "archive root key round-trip");
            } finally {
                wipe(encoded);
            }
        }
    }

    private static void testAccountBundleDefensiveCopies() {
        try (AccountRecoveryKeyBundle bundle = AccountRecoveryKeyBundle.generate(new SecureRandom())) {
            byte[] signingSeed = bundle.copyAccountRootSigningSeed();
            byte[] archiveKey = bundle.copyArchiveRootKey();
            byte[] originalSigning = bundle.copyAccountRootSigningSeed();
            byte[] originalArchive = bundle.copyArchiveRootKey();
            signingSeed[0] ^= 0x01;
            archiveKey[0] ^= 0x01;
            try {
                check(Arrays.equals(originalSigning, bundle.copyAccountRootSigningSeed()),
                        "account signing-seed accessor returns defensive copy");
                check(Arrays.equals(originalArchive, bundle.copyArchiveRootKey()),
                        "archive-key accessor returns defensive copy");
            } finally {
                wipe(signingSeed); wipe(archiveKey); wipe(originalSigning); wipe(originalArchive);
            }
        }
    }

    private static void testAccountBundleRejectsInvalidFormat() {
        byte[] invalid = new byte[73];
        expect(IllegalArgumentException.class,
                () -> AccountRecoveryKeyBundle.fromEncoded(invalid),
                "account bundle must reject invalid magic and format");
        wipe(invalid);
    }

    private static void testRecoveryEnvelopeRoundTripAndDecode() throws Exception {
        SecureRandom random = new SecureRandom();
        byte[] recoverySecret = RecoveryEnvelopeCrypto.newRecoverySecret(random);
        try (AccountRecoveryKeyBundle original = AccountRecoveryKeyBundle.generate(random)) {
            RecoveryEnvelopeCrypto.Envelope envelope = RecoveryEnvelopeCrypto.wrap(
                    "acct_0123456789", 1, original, recoverySecret, random);
            byte[] encoded = envelope.encode();
            try {
                check(encoded.length == 144, "recovery envelope v1 has the documented fixed length");
                RecoveryEnvelopeCrypto.Envelope decoded = RecoveryEnvelopeCrypto.Envelope.decode(encoded);
                try (AccountRecoveryKeyBundle restored = RecoveryEnvelopeCrypto.unwrap(
                        "acct_0123456789", 1, decoded, recoverySecret)) {
                    check(Arrays.equals(original.copyAccountRootSigningSeed(), restored.copyAccountRootSigningSeed()),
                            "recovery envelope restores account signing seed");
                    check(Arrays.equals(original.copyArchiveRootKey(), restored.copyArchiveRootKey()),
                            "recovery envelope restores archive key");
                }
            } finally {
                wipe(encoded);
                wipe(recoverySecret);
            }
        }
    }

    private static void testRecoveryEnvelopeRejectsWrongSecret() throws Exception {
        SecureRandom random = new SecureRandom();
        byte[] correct = RecoveryEnvelopeCrypto.newRecoverySecret(random);
        byte[] wrong = RecoveryEnvelopeCrypto.newRecoverySecret(random);
        try (AccountRecoveryKeyBundle original = AccountRecoveryKeyBundle.generate(random)) {
            RecoveryEnvelopeCrypto.Envelope envelope = RecoveryEnvelopeCrypto.wrap(
                    "acct_wrong_key", 1, original, correct, random);
            expect(AEADBadTagException.class,
                    () -> RecoveryEnvelopeCrypto.unwrap("acct_wrong_key", 1, envelope, wrong),
                    "wrong recovery secret must fail authentication");
        } finally {
            wipe(correct);
            wipe(wrong);
        }
    }

    private static void testRecoveryEnvelopeBindsAccountAndVersion() throws Exception {
        SecureRandom random = new SecureRandom();
        byte[] secret = RecoveryEnvelopeCrypto.newRecoverySecret(random);
        try (AccountRecoveryKeyBundle original = AccountRecoveryKeyBundle.generate(random)) {
            RecoveryEnvelopeCrypto.Envelope envelope = RecoveryEnvelopeCrypto.wrap(
                    "acct_owner", 7, original, secret, random);
            expect(AEADBadTagException.class,
                    () -> RecoveryEnvelopeCrypto.unwrap("acct_other", 7, envelope, secret),
                    "recovery envelope must be bound to account ID");
            expect(IllegalArgumentException.class,
                    () -> RecoveryEnvelopeCrypto.unwrap("acct_owner", 6, envelope, secret),
                    "recovery envelope must reject key-version rollback");
        } finally {
            wipe(secret);
        }
    }

    private static void testRecoveryEnvelopeRejectsTampering() throws Exception {
        SecureRandom random = new SecureRandom();
        byte[] secret = RecoveryEnvelopeCrypto.newRecoverySecret(random);
        try (AccountRecoveryKeyBundle original = AccountRecoveryKeyBundle.generate(random)) {
            byte[] encoded = RecoveryEnvelopeCrypto.wrap("acct_tamper", 1, original, secret, random).encode();
            encoded[encoded.length - 1] ^= 0x01;
            RecoveryEnvelopeCrypto.Envelope tampered = RecoveryEnvelopeCrypto.Envelope.decode(encoded);
            expect(AEADBadTagException.class,
                    () -> RecoveryEnvelopeCrypto.unwrap("acct_tamper", 1, tampered, secret),
                    "tampered recovery ciphertext must fail authentication");
            wipe(encoded);
        } finally {
            wipe(secret);
        }
    }

    private static void testRecoveryEnvelopeRejectsMalformedInput() throws Exception {
        expect(IllegalArgumentException.class,
                () -> RecoveryEnvelopeCrypto.Envelope.decode(new byte[8]),
                "truncated recovery envelope must be rejected");
        SecureRandom random = new SecureRandom();
        byte[] shortSecret = new byte[31];
        try (AccountRecoveryKeyBundle bundle = AccountRecoveryKeyBundle.generate(random)) {
            expect(IllegalArgumentException.class,
                    () -> RecoveryEnvelopeCrypto.wrap("acct_malformed", 1, bundle, shortSecret, random),
                    "short recovery secret must be rejected");
        }
    }

    private static void testRecoveryEnvelopeDoesNotContainPlaintextSecrets() throws Exception {
        SecureRandom random = new SecureRandom();
        byte[] recoverySecret = RecoveryEnvelopeCrypto.newRecoverySecret(random);
        try (AccountRecoveryKeyBundle bundle = AccountRecoveryKeyBundle.generate(random)) {
            byte[] signingSeed = bundle.copyAccountRootSigningSeed();
            byte[] archiveKey = bundle.copyArchiveRootKey();
            RecoveryEnvelopeCrypto.Envelope envelope = RecoveryEnvelopeCrypto.wrap(
                    "acct_ciphertext_only", 1, bundle, recoverySecret, random);
            byte[] encoded = envelope.encode();
            try {
                check(!contains(encoded, signingSeed), "server envelope must not contain plaintext account signing seed");
                check(!contains(encoded, archiveKey), "server envelope must not contain plaintext archive key");
                check(!contains(encoded, recoverySecret), "server envelope must not contain plaintext recovery secret");
            } finally {
                wipe(signingSeed);
                wipe(archiveKey);
                wipe(encoded);
                wipe(recoverySecret);
            }
        }
    }

    private static void testRecoveryEnvelopeUsesFreshRandomness() throws Exception {
        SecureRandom random = new SecureRandom();
        byte[] recoverySecret = RecoveryEnvelopeCrypto.newRecoverySecret(random);
        try (AccountRecoveryKeyBundle bundle = AccountRecoveryKeyBundle.generate(random)) {
            byte[] first = RecoveryEnvelopeCrypto.wrap(
                    "acct_randomness", 1, bundle, recoverySecret, random).encode();
            byte[] second = RecoveryEnvelopeCrypto.wrap(
                    "acct_randomness", 1, bundle, recoverySecret, random).encode();
            try {
                check(!Arrays.equals(first, second), "fresh salt and nonce must produce distinct envelopes");
            } finally {
                wipe(first);
                wipe(second);
                wipe(recoverySecret);
            }
        }
    }

    private static void testRecoveryEnvelopeDefensiveCopies() throws Exception {
        SecureRandom random = new SecureRandom();
        byte[] recoverySecret = RecoveryEnvelopeCrypto.newRecoverySecret(random);
        try (AccountRecoveryKeyBundle bundle = AccountRecoveryKeyBundle.generate(random)) {
            RecoveryEnvelopeCrypto.Envelope envelope = RecoveryEnvelopeCrypto.wrap(
                    "acct_defensive", 1, bundle, recoverySecret, random);
            byte[] salt = envelope.salt();
            byte[] nonce = envelope.nonce();
            byte[] ciphertext = envelope.ciphertext();
            byte[] baseline = envelope.encode();
            salt[0] ^= 0x01;
            nonce[0] ^= 0x01;
            ciphertext[0] ^= 0x01;
            try {
                check(Arrays.equals(baseline, envelope.encode()), "envelope accessors must return defensive copies");
            } finally {
                wipe(salt);
                wipe(nonce);
                wipe(ciphertext);
                wipe(baseline);
                wipe(recoverySecret);
            }
        }
    }

    private static void testDeviceEnvelopeRoundTrip() throws Exception {
        SecureRandom random = new SecureRandom();
        SecretKey deviceKey = aesKey();
        try (AccountRecoveryKeyBundle recoveryBundle = AccountRecoveryKeyBundle.generate(random)) {
            byte[] archiveKey = recoveryBundle.copyArchiveRootKey();
            byte[] accountRootSeed = recoveryBundle.copyAccountRootSigningSeed();
            byte[] encoded = DeviceArchiveKeyEnvelopeCrypto.wrap(
                    "acct_device", "device_primary", 3, archiveKey, deviceKey, random);
            try {
                byte[] restored = DeviceArchiveKeyEnvelopeCrypto.unwrap(
                        "acct_device", "device_primary", 3, encoded, deviceKey);
                try {
                    check(Arrays.equals(archiveKey, restored),
                            "device envelope restores Archive Root Key");
                    check(!contains(encoded, accountRootSeed),
                            "per-device envelope must not contain Account Root Signing Seed");
                    check(!contains(encoded, archiveKey),
                            "per-device envelope must not contain plaintext Archive Root Key");
                } finally {
                    wipe(restored);
                }
            } finally {
                wipe(archiveKey);
                wipe(accountRootSeed);
                wipe(encoded);
            }
        }
    }

    private static void testDeviceEnvelopeKeyVersionParsing() throws Exception {
        SecureRandom random = new SecureRandom();
        SecretKey deviceKey = aesKey();
        byte[] archiveKey = new byte[32];
        random.nextBytes(archiveKey);
        try {
            byte[] encoded = DeviceArchiveKeyEnvelopeCrypto.wrap(
                    "acct_version", "device_version", 9, archiveKey, deviceKey, random);
            try {
                check(DeviceArchiveKeyEnvelopeCrypto.keyVersion(encoded) == 9,
                        "device archive envelope key-version parser returns validated version");
                expect(IllegalArgumentException.class,
                        () -> DeviceArchiveKeyEnvelopeCrypto.unwrap("acct_version", "device_version", 8, encoded, deviceKey),
                        "device envelope rejects unexpected key version");
                byte[] malformed = encoded.clone();
                malformed[0] ^= 0x01;
                expect(IllegalArgumentException.class,
                        () -> DeviceArchiveKeyEnvelopeCrypto.keyVersion(malformed),
                        "device archive envelope parser rejects invalid magic");
                wipe(malformed);
            } finally {
                wipe(encoded);
            }
        } finally {
            wipe(archiveKey);
        }
    }

    private static void testDeviceEnvelopeBindsAccountAndDevice() throws Exception {
        SecureRandom random = new SecureRandom();
        SecretKey deviceKey = aesKey();
        byte[] archiveKey = new byte[32];
        random.nextBytes(archiveKey);
        try {
            byte[] encoded = DeviceArchiveKeyEnvelopeCrypto.wrap(
                    "acct_device_a", "device_a", 1, archiveKey, deviceKey, random);
            expect(AEADBadTagException.class,
                    () -> DeviceArchiveKeyEnvelopeCrypto.unwrap("acct_device_b", "device_a", 1, encoded, deviceKey),
                    "device archive envelope must be bound to account ID");
            expect(AEADBadTagException.class,
                    () -> DeviceArchiveKeyEnvelopeCrypto.unwrap("acct_device_a", "device_b", 1, encoded, deviceKey),
                    "device archive envelope must be bound to device ID");
            SecretKey wrongDeviceKey = aesKey();
            expect(AEADBadTagException.class,
                    () -> DeviceArchiveKeyEnvelopeCrypto.unwrap("acct_device_a", "device_a", 1, encoded, wrongDeviceKey),
                    "device archive envelope rejects a different device wrapping key");
            wipe(encoded);
        } finally {
            wipe(archiveKey);
        }
    }

    private static void testDeviceEnvelopeRejectsTampering() throws Exception {
        SecureRandom random = new SecureRandom();
        SecretKey deviceKey = aesKey();
        byte[] archiveKey = new byte[32];
        random.nextBytes(archiveKey);
        try {
            byte[] encoded = DeviceArchiveKeyEnvelopeCrypto.wrap(
                    "acct_device_tamper", "device_a", 1, archiveKey, deviceKey, random);
            encoded[encoded.length - 1] ^= 0x40;
            expect(AEADBadTagException.class,
                    () -> DeviceArchiveKeyEnvelopeCrypto.unwrap(
                            "acct_device_tamper", "device_a", 1, encoded, deviceKey),
                    "tampered device archive envelope must fail authentication");
            wipe(encoded);
        } finally {
            wipe(archiveKey);
        }
    }

    private static void testBundleClearsSecretsOnClose() {
        AccountRecoveryKeyBundle bundle = AccountRecoveryKeyBundle.generate(new SecureRandom());
        bundle.close();
        expect(IllegalStateException.class, bundle::encode, "closed key bundle must not expose secrets");
    }

    private static SecretKey aesKey() throws GeneralSecurityException {
        KeyGenerator generator = KeyGenerator.getInstance("AES");
        generator.init(256);
        return generator.generateKey();
    }

    private static void expect(Class<? extends Throwable> type, ThrowingRunnable action, String message) {
        try {
            action.run();
        } catch (Throwable failure) {
            if (type.isInstance(failure)) {
                passed++;
                return;
            }
            throw new AssertionError(message + ": expected " + type.getSimpleName() + ", got " + failure, failure);
        }
        throw new AssertionError(message + ": expected " + type.getSimpleName() + " but nothing was thrown");
    }

    private static void check(boolean condition, String message) {
        if (!condition) throw new AssertionError(message);
        passed++;
    }


    private static boolean contains(byte[] haystack, byte[] needle) {
        if (haystack == null || needle == null || needle.length == 0 || needle.length > haystack.length) return false;
        for (int offset = 0; offset <= haystack.length - needle.length; offset++) {
            boolean match = true;
            for (int i = 0; i < needle.length; i++) {
                if (haystack[offset + i] != needle[i]) {
                    match = false;
                    break;
                }
            }
            if (match) return true;
        }
        return false;
    }

    private static byte[] repeated(byte value, int count) {
        byte[] result = new byte[count];
        Arrays.fill(result, value);
        return result;
    }

    private static byte[] hex(String value) {
        if ((value.length() & 1) != 0) throw new IllegalArgumentException("Hex input must have even length.");
        byte[] result = new byte[value.length() / 2];
        for (int i = 0; i < result.length; i++) {
            result[i] = (byte) Integer.parseInt(value.substring(i * 2, i * 2 + 2), 16);
        }
        return result;
    }

    private static void wipe(byte[] value) {
        if (value != null) Arrays.fill(value, (byte) 0);
    }

    private interface ThrowingRunnable { void run() throws Exception; }
}
