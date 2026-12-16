package org.keel.messenger

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.util.Base64
import java.io.File
import java.io.FileOutputStream
import java.nio.charset.StandardCharsets
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.ECGenParameterSpec
import java.security.KeyFactory
import java.security.MessageDigest
import java.util.Locale

/**
 * Owns the app's device identity and signing keys.
 *
 * Private keys are generated and kept by Android Keystore. Only X.509 public-key
 * encodings are exported. The backend currently understands P-256 ECDSA keys and
 * SHA256withECDSA ASN.1 signatures; this class matches that wire contract.
 *
 * This is device-authentication material only. It is NOT a replacement for the
 * separate Signal-style E2EE identity/session keys that will be integrated later.
 */
class DeviceKeyManager(context: Context) {
    private val deviceIdFile = File(context.applicationContext.noBackupFilesDir, DEVICE_ID_FILE)

    @Synchronized
    fun getOrCreateDeviceId(): String {
        if (deviceIdFile.exists()) {
            val stored = deviceIdFile.readText(StandardCharsets.US_ASCII).trim()
            require(DEVICE_ID_PATTERN.matches(stored)) { "Stored device ID is invalid; refusing to silently replace it." }
            return stored
        }
        val generated = newDeviceId()
        val temporary = File(deviceIdFile.parentFile, ".${DEVICE_ID_FILE}.tmp")
        try {
            FileOutputStream(temporary).use { output ->
                output.write(generated.toByteArray(StandardCharsets.US_ASCII))
                output.fd.sync()
            }
            if (!temporary.renameTo(deviceIdFile)) {
                error("Could not persist the local device ID.")
            }
        } finally {
            temporary.delete()
        }
        return generated
    }

    enum class KeyStorage { HARDWARE_BACKED, SOFTWARE_BACKED, UNKNOWN }

    private val keyStore: KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply {
        load(null)
    }

    fun newDeviceId(): String {
        val bytes = ByteArray(16)
        SecureRandom().nextBytes(bytes)
        return base64Url(bytes)
    }

    fun getOrCreateIdentityKeyPair(): KeyPair = getOrCreateKeyPair(IDENTITY_ALIAS)

    fun getOrCreateDeviceSigningKeyPair(): KeyPair = getOrCreateKeyPair(SIGNING_ALIAS)

    fun identityPublicKeyBase64Url(): String = encodePublicKey(getOrCreateIdentityKeyPair())

    fun signingPublicKeyBase64Url(): String = encodePublicKey(getOrCreateDeviceSigningKeyPair())

    fun signInitialDeviceBootstrap(username: String, deviceId: String): String {
        val normalizedUsername = username.trim().lowercase(Locale.ROOT)
        val signingPublicKey = getOrCreateDeviceSigningKeyPair().public.encoded
        val payload = listOf(
            "KEEL-DEVICE-BOOTSTRAP-V1",
            normalizedUsername,
            deviceId,
            base64Url(signingPublicKey)
        ).joinToString("\n").toByteArray(StandardCharsets.UTF_8)
        return signWithAlias(IDENTITY_ALIAS, payload)
    }

    /**
     * Binds the first device identity key to the separately generated account
     * root Ed25519 public key. The root seed itself is never passed here.
     */
    fun signInitialDeviceBootstrapV2(
        username: String,
        deviceId: String,
        accountRootSigningPublicKey: ByteArray
    ): String {
        require(accountRootSigningPublicKey.size == 32) {
            "Account root Ed25519 public key must contain exactly 32 bytes"
        }
        val normalizedUsername = username.trim().lowercase(Locale.ROOT)
        require(normalizedUsername.matches(Regex("^[a-z0-9][a-z0-9._-]{2,31}$"))) {
            "Username must be canonical lowercase ASCII"
        }
        require(DEVICE_ID_PATTERN.matches(deviceId)) { "Device ID is invalid" }
        val signingPublicKey = getOrCreateDeviceSigningKeyPair().public.encoded
        val payload = org.keel.messenger.crypto.RootRecoveryPayload.buildBootstrapV2(
            normalizedUsername,
            deviceId,
            signingPublicKey,
            accountRootSigningPublicKey
        )
        return signWithAlias(IDENTITY_ALIAS, payload)
    }

    fun signDeviceLink(accountId: String, targetDeviceId: String, targetSigningPublicKey: ByteArray): String {
        val payload = listOf(
            "KEEL-DEVICE-LINK-V1",
            accountId,
            targetDeviceId,
            base64Url(targetSigningPublicKey)
        ).joinToString("\n").toByteArray(StandardCharsets.UTF_8)
        return signWithAlias(IDENTITY_ALIAS, payload)
    }

    fun signAuthenticationChallenge(
        accountId: String,
        deviceId: String,
        challengeId: String,
        challengeBytes: ByteArray
    ): String {
        val payload = listOf(
            "KEEL-AUTH-V1",
            accountId,
            deviceId,
            challengeId,
            base64Url(challengeBytes)
        ).joinToString("\n").toByteArray(StandardCharsets.UTF_8)
        return signWithAlias(SIGNING_ALIAS, payload)
    }

    fun signMessageEnvelope(
        messageId: String,
        senderAccountId: String,
        senderDeviceId: String,
        recipientAccountId: String,
        recipientDeviceId: String,
        ciphertext: ByteArray
    ): String {
        val ciphertextDigest = MessageDigest.getInstance("SHA-256").digest(ciphertext)
        val digestHex = ciphertextDigest.joinToString("") { byte -> "%02x".format(byte.toInt() and 0xff) }
        val payload = listOf(
            "KEEL-MESSAGE-V1",
            messageId,
            senderAccountId,
            senderDeviceId,
            recipientAccountId,
            recipientDeviceId,
            digestHex
        ).joinToString("\n").toByteArray(StandardCharsets.UTF_8)
        return signWithAlias(SIGNING_ALIAS, payload)
    }

    fun identityKeyStorage(): KeyStorage = keyStorageFor(IDENTITY_ALIAS)

    fun signingKeyStorage(): KeyStorage = keyStorageFor(SIGNING_ALIAS)

    fun deleteDeviceKeys() {
        if (keyStore.containsAlias(SIGNING_ALIAS)) keyStore.deleteEntry(SIGNING_ALIAS)
        if (keyStore.containsAlias(IDENTITY_ALIAS)) keyStore.deleteEntry(IDENTITY_ALIAS)
    }

    private fun getOrCreateKeyPair(alias: String): KeyPair {
        val existingPrivateKey = keyStore.getKey(alias, null) as? PrivateKey
        val existingCertificate = keyStore.getCertificate(alias)
        if (existingPrivateKey != null && existingCertificate?.publicKey != null) {
            return KeyPair(existingCertificate.publicKey, existingPrivateKey)
        }
        if (existingPrivateKey != null || existingCertificate != null) {
            keyStore.deleteEntry(alias)
        }

        val generator = KeyPairGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_EC,
            ANDROID_KEYSTORE
        )
        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        )
            .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(false)
            .build()
        generator.initialize(spec)
        return generator.generateKeyPair()
    }

    private fun signWithAlias(alias: String, payload: ByteArray): String {
        getOrCreateKeyPair(alias)
        val privateKey = keyStore.getKey(alias, null) as? PrivateKey
            ?: error("Android Keystore did not return the device private key")
        val signer = Signature.getInstance("SHA256withECDSA")
        signer.initSign(privateKey)
        signer.update(payload)
        return base64Url(signer.sign())
    }

    private fun keyStorageFor(alias: String): KeyStorage {
        return try {
            getOrCreateKeyPair(alias)
            val privateKey = keyStore.getKey(alias, null) as PrivateKey
            val factory = KeyFactory.getInstance(privateKey.algorithm, ANDROID_KEYSTORE)
            val keyInfo = factory.getKeySpec(privateKey, KeyInfo::class.java)
            @Suppress("DEPRECATION")
            if (keyInfo.isInsideSecureHardware) KeyStorage.HARDWARE_BACKED else KeyStorage.SOFTWARE_BACKED
        } catch (_: Exception) {
            KeyStorage.UNKNOWN
        }
    }

    private fun encodePublicKey(pair: KeyPair): String = base64Url(pair.public.encoded)

    private fun base64Url(value: ByteArray): String = Base64.encodeToString(
        value,
        Base64.URL_SAFE or Base64.NO_WRAP or Base64.NO_PADDING
    )

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val DEVICE_ID_FILE = "keel-device-id-v1.txt"
        val DEVICE_ID_PATTERN = Regex("^[A-Za-z0-9_-]{20,30}$")
        const val IDENTITY_ALIAS = "keel.identity.p256.v1"
        const val SIGNING_ALIAS = "keel.device-signing.p256.v1"
    }
}
