package org.keel.messenger.crypto;

import java.security.GeneralSecurityException;
import java.util.Arrays;
import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;

/**
 * Narrow adapter for KEEL's recovery-only Ed25519 account root key.
 *
 * The seed is deliberately not an Android Keystore device key: it must be
 * recoverable from the user-held encrypted Emergency Recovery Envelope. It is
 * passed to Bouncy Castle only for the short operation that derives the public
 * key or creates a root authorization signature. Callers must clear their own
 * seed and bundle copies as soon as the operation finishes.
 *
 * Do not reuse this key for device authentication, MLS credentials, archive
 * encryption, or routine message signatures.
 *
 * Bouncy Castle's lightweight Ed25519 implementation is used so API 26-32 do
 * not depend on Android's platform Ed25519 JCA provider. Secret material held
 * inside library objects cannot be guaranteed to be zeroized before GC; callers
 * must keep these objects short-lived and never retain this adapter's inputs.
 */
public final class AccountRootEd25519 {
    public static final int SEED_BYTES = 32;
    public static final int PUBLIC_KEY_BYTES = 32;
    public static final int SIGNATURE_BYTES = 64;

    private AccountRootEd25519() { }

    /** Derives the raw Ed25519 public key expected by the Go backend. */
    public static byte[] derivePublicKey(byte[] rootSeed) throws GeneralSecurityException {
        requireSeed(rootSeed);
        byte[] seedCopy = rootSeed.clone();
        try {
            Ed25519PrivateKeyParameters privateKey = new Ed25519PrivateKeyParameters(seedCopy, 0);
            return privateKey.generatePublicKey().getEncoded();
        } finally {
            wipe(seedCopy);
        }
    }

    /** Signs a one-time root-authorized replacement-device enrollment. */
    public static byte[] signRecoveryEnrollmentV2(
            byte[] rootSeed,
            String accountId,
            String challengeId,
            String deviceId,
            byte[] deviceSigningPublicKeyDer,
            byte[] challengeBytes
    ) throws GeneralSecurityException {
        requireSeed(rootSeed);
        byte[] seedCopy = rootSeed.clone();
        byte[] payload = RootRecoveryPayload.buildEnrollmentV2(
                accountId, challengeId, deviceId, deviceSigningPublicKeyDer, challengeBytes);
        Ed25519Signer signer = new Ed25519Signer();
        try {
            Ed25519PrivateKeyParameters privateKey = new Ed25519PrivateKeyParameters(seedCopy, 0);
            signer.init(true, privateKey);
            signer.update(payload, 0, payload.length);
            byte[] signature = signer.generateSignature();
            if (signature.length != SIGNATURE_BYTES) {
                wipe(signature);
                throw new GeneralSecurityException("Bouncy Castle returned an unexpected Ed25519 signature length.");
            }
            return signature;
        } finally {
            signer.reset();
            wipe(seedCopy);
            wipe(payload);
        }
    }

    /** Signs a recovery-envelope create/rotation request using the recovery-only root seed. */
    public static byte[] signRecoveryEnvelopeUploadV1(
            byte[] rootSeed,
            String accountId,
            RecoveryEnvelopeCrypto.Envelope envelope
    ) throws GeneralSecurityException {
        requireSeed(rootSeed);
        byte[] seedCopy = rootSeed.clone();
        byte[] payload = RecoveryEnvelopeUploadPayload.buildV1(accountId, envelope);
        Ed25519Signer signer = new Ed25519Signer();
        try {
            Ed25519PrivateKeyParameters privateKey = new Ed25519PrivateKeyParameters(seedCopy, 0);
            signer.init(true, privateKey);
            signer.update(payload, 0, payload.length);
            byte[] signature = signer.generateSignature();
            if (signature.length != SIGNATURE_BYTES) {
                wipe(signature);
                throw new GeneralSecurityException("Bouncy Castle returned an unexpected Ed25519 signature length.");
            }
            return signature;
        } finally {
            signer.reset();
            wipe(seedCopy);
            wipe(payload);
        }
    }

    /** Local verification helper; the backend remains authoritative. */
    public static boolean verifyRecoveryEnvelopeUploadV1(
            byte[] rootPublicKey,
            byte[] signature,
            String accountId,
            RecoveryEnvelopeCrypto.Envelope envelope
    ) throws GeneralSecurityException {
        if (rootPublicKey == null || rootPublicKey.length != PUBLIC_KEY_BYTES
                || signature == null || signature.length != SIGNATURE_BYTES) {
            return false;
        }
        byte[] publicCopy = rootPublicKey.clone();
        byte[] signatureCopy = signature.clone();
        byte[] payload = null;
        Ed25519Signer verifier = new Ed25519Signer();
        try {
            payload = RecoveryEnvelopeUploadPayload.buildV1(accountId, envelope);
            Ed25519PublicKeyParameters publicKey = new Ed25519PublicKeyParameters(publicCopy, 0);
            verifier.init(false, publicKey);
            verifier.update(payload, 0, payload.length);
            return verifier.verifySignature(signatureCopy);
        } catch (IllegalArgumentException malformedInput) {
            // Malformed identifiers/envelopes/keys are invalid proofs, not app-level exceptions.
            return false;
        } finally {
            verifier.reset();
            wipe(publicCopy);
            wipe(signatureCopy);
            wipe(payload);
        }
    }

    /**
     * Local consistency check used by tests and recovery review; server
     * verification remains authoritative. Returns false for invalid signatures.
     */
    public static boolean verifyRecoveryEnrollmentV2(
            byte[] rootPublicKey,
            byte[] signature,
            String accountId,
            String challengeId,
            String deviceId,
            byte[] deviceSigningPublicKeyDer,
            byte[] challengeBytes
    ) throws GeneralSecurityException {
        if (rootPublicKey == null || rootPublicKey.length != PUBLIC_KEY_BYTES
                || signature == null || signature.length != SIGNATURE_BYTES) {
            return false;
        }
        byte[] publicCopy = rootPublicKey.clone();
        byte[] signatureCopy = signature.clone();
        byte[] payload = null;
        Ed25519Signer verifier = new Ed25519Signer();
        try {
            payload = RootRecoveryPayload.buildEnrollmentV2(
                    accountId, challengeId, deviceId, deviceSigningPublicKeyDer, challengeBytes);
            Ed25519PublicKeyParameters publicKey = new Ed25519PublicKeyParameters(publicCopy, 0);
            verifier.init(false, publicKey);
            verifier.update(payload, 0, payload.length);
            return verifier.verifySignature(signatureCopy);
        } catch (IllegalArgumentException malformedInput) {
            // Malformed identifiers, device keys or challenges must fail closed.
            return false;
        } finally {
            verifier.reset();
            wipe(publicCopy);
            wipe(signatureCopy);
            wipe(payload);
        }
    }

    public static void clear(byte[] secret) {
        wipe(secret);
    }

    private static void requireSeed(byte[] seed) {
        if (seed == null || seed.length != SEED_BYTES) {
            throw new IllegalArgumentException("Account root Ed25519 seed must contain exactly 32 bytes.");
        }
    }

    private static void wipe(byte[] value) {
        if (value != null) Arrays.fill(value, (byte) 0);
    }
}
