package org.keel.messenger

import android.content.Context
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.io.File
import java.io.FileOutputStream
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import org.keel.messenger.crypto.DeviceArchiveKeyEnvelopeCrypto

/**
 * Stores only the Archive Root Key for this device, encrypted under a
 * per-account non-exportable Android Keystore AES key. The Account Root
 * Signing Seed is deliberately NOT persisted in every trusted device.
 */
class DeviceArchiveKeyStore(
    context: Context,
    private val deviceId: String,
) {
    private val appContext = context.applicationContext
    private val directory = File(appContext.noBackupFilesDir, DIRECTORY_NAME)
    private val keyStore: KeyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
    private val random = SecureRandom()

    enum class LocalKeyProtection { HARDWARE_BACKED, SOFTWARE_BACKED, UNKNOWN }

    @Synchronized
    fun save(accountId: String, keyVersion: Int, archiveRootKey: ByteArray) {
        require(keyVersion > 0) { "Key version must be positive." }
        require(archiveRootKey.size == ARCHIVE_KEY_BYTES) { "Archive Root Key must be 32 bytes." }
        ensureDirectory()
        val target = archiveKeyFile(accountId)
        if (target.exists() && (!target.isFile || Files.isSymbolicLink(target.toPath()))) {
            throw IllegalStateException("The existing local archive-key path is not a regular file.")
        }
        // If a file already exists, its original Keystore key must still be
        // present. Never create a replacement key and silently lose the data.
        val wrappingKey = if (target.exists()) getExistingWrappingKey(accountId)
            else getOrCreateWrappingKey(accountId)
        if (target.exists()) {
            val previous = target.readBytes()
            try {
                val previousVersion = DeviceArchiveKeyEnvelopeCrypto.keyVersion(previous)
                require(keyVersion > previousVersion) {
                    "A replacement Archive Root Key must use a higher key version."
                }
                val verifiedKey = DeviceArchiveKeyEnvelopeCrypto.unwrap(
                    accountId, deviceId, previousVersion, previous, wrappingKey,
                )
                verifiedKey.fill(0)
            } finally {
                previous.fill(0)
            }
        }
        val encrypted = DeviceArchiveKeyEnvelopeCrypto.wrap(
            accountId, deviceId, keyVersion, archiveRootKey, wrappingKey, random,
        )
        val temporary = File(directory, ".${target.name}.${random.nextInt().toUInt().toString(16)}.tmp")
        try {
            FileOutputStream(temporary).use { output ->
                output.write(encrypted)
                output.fd.sync()
            }
            try {
                Files.move(
                    temporary.toPath(), target.toPath(),
                    StandardCopyOption.ATOMIC_MOVE,
                    StandardCopyOption.REPLACE_EXISTING,
                )
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(temporary.toPath(), target.toPath(), StandardCopyOption.REPLACE_EXISTING)
            }
        } finally {
            temporary.delete()
            encrypted.fill(0)
        }
    }

    @Synchronized
    fun load(accountId: String, expectedKeyVersion: Int): ByteArray {
        require(expectedKeyVersion > 0) { "Key version must be positive." }
        val target = archiveKeyFile(accountId)
        if (!target.exists() || !target.isFile || target.length() !in 1..MAX_ENVELOPE_BYTES.toLong()) {
            throw IllegalStateException("The local Archive Root Key is missing or invalid.")
        }
        if (Files.isSymbolicLink(target.toPath())) {
            throw IllegalStateException("The local Archive Root Key path is invalid.")
        }
        val wrappingKey = getExistingWrappingKey(accountId)
        val encrypted = target.readBytes()
        return try {
            DeviceArchiveKeyEnvelopeCrypto.unwrap(
                accountId, deviceId, expectedKeyVersion, encrypted, wrappingKey,
            )
        } finally {
            encrypted.fill(0)
        }
    }

    @Synchronized
    fun delete(accountId: String) {
        val target = archiveKeyFile(accountId)
        if (target.exists() && !target.delete()) {
            throw IllegalStateException("The local encrypted Archive Root Key could not be deleted.")
        }
        val alias = keyAlias(accountId)
        if (keyStore.containsAlias(alias)) keyStore.deleteEntry(alias)
    }

    @Synchronized
    fun localKeyProtection(accountId: String): LocalKeyProtection {
        return try {
            val key = getOrCreateWrappingKey(accountId)
            val factory = java.security.KeyFactory.getInstance(key.algorithm, ANDROID_KEYSTORE)
            val info = factory.getKeySpec(key, android.security.keystore.KeyInfo::class.java)
            @Suppress("DEPRECATION")
            if (info.isInsideSecureHardware) LocalKeyProtection.HARDWARE_BACKED
            else LocalKeyProtection.SOFTWARE_BACKED
        } catch (_: Exception) {
            LocalKeyProtection.UNKNOWN
        }
    }

    private fun getOrCreateWrappingKey(accountId: String): SecretKey {
        val alias = keyAlias(accountId)
        (keyStore.getKey(alias, null) as? SecretKey)?.let { return it }
        if (archiveKeyFile(accountId).exists()) {
            throw IllegalStateException("The device wrapping key is missing; use account recovery. Existing data was not overwritten.")
        }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setKeySize(256)
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setRandomizedEncryptionRequired(true)
            .setUserAuthenticationRequired(false)
            .build()
        generator.init(spec)
        return generator.generateKey()
    }

    private fun getExistingWrappingKey(accountId: String): SecretKey {
        return (keyStore.getKey(keyAlias(accountId), null) as? SecretKey)
            ?: throw IllegalStateException("The device wrapping key is unavailable; use account/device recovery.")
    }

    private fun archiveKeyFile(accountId: String): File {
        require(IDENTIFIER.matches(accountId)) { "Account ID has an invalid format." }
        val digest = MessageDigest.getInstance("SHA-256").digest(accountId.toByteArray(Charsets.UTF_8))
        val name = digest.joinToString("") { byte -> "%02x".format(byte.toInt() and 0xff) } + FILE_EXTENSION
        digest.fill(0)
        return File(directory, name)
    }

    private fun keyAlias(accountId: String): String = "keel.archive.wrap.v1." +
        archiveKeyFile(accountId).name.removeSuffix(FILE_EXTENSION)

    private fun ensureDirectory() {
        if (!directory.exists() && !directory.mkdirs()) {
            throw IllegalStateException("The local archive-key directory is unavailable.")
        }
        if (!directory.isDirectory) throw IllegalStateException("The local archive-key path is invalid.")
    }

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val DIRECTORY_NAME = "archive-root-keys-v1"
        const val FILE_EXTENSION = ".kak"
        const val ARCHIVE_KEY_BYTES = 32
        const val MAX_ENVELOPE_BYTES = 256
        val IDENTIFIER = Regex("^[A-Za-z0-9_-]{1,128}$")
    }
}
