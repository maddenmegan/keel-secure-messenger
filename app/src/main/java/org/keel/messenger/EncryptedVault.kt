package org.keel.messenger

import android.content.Context
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.io.FileOutputStream
import java.nio.ByteBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.util.UUID
import javax.crypto.Cipher
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * Local-only encrypted notes for the Private Vault.
 *
 * Notes are stored under noBackupFilesDir, each record uses a random identifier,
 * and the content is encrypted with AES-256-GCM using a non-exportable Android
 * Keystore key. The identifier and format version are authenticated as AAD.
 *
 * This component does not provide account sync, biometric gating, recovery, or
 * protection against an attacker controlling an already-unlocked app process.
 */
class EncryptedVault internal constructor(
    private val directory: File,
    private val keyProvider: VaultKeyProvider
) {
    constructor(context: Context) : this(
        File(context.applicationContext.noBackupFilesDir, VAULT_DIRECTORY),
        AndroidKeyStoreVaultKeyProvider()
    )

    data class Note(
        val id: String,
        val title: String,
        val body: String,
        val updatedAtMillis: Long
    )

    @Synchronized
    fun listNotes(): List<Note> {
        ensureDirectory()
        val notes = directory.listFiles()
            ?.filter { it.isFile && it.name.endsWith(FILE_EXTENSION) }
            ?.map { file -> decryptNote(file) }
            ?: emptyList()
        return notes.sortedByDescending { it.updatedAtMillis }
    }

    @Synchronized
    fun saveNote(title: String, body: String): Note {
        val cleanTitle = title.trim()
        require(cleanTitle.isNotEmpty()) { "A note title is required." }
        require(cleanTitle.length <= MAX_TITLE_CHARS) { "The title is too long." }

        val titleBytes = cleanTitle.toByteArray(StandardCharsets.UTF_8)
        val bodyBytes = body.toByteArray(StandardCharsets.UTF_8)
        require(titleBytes.size <= MAX_TITLE_BYTES) { "The title is too large." }
        require(bodyBytes.size <= MAX_BODY_BYTES) { "The note is too large." }

        ensureDirectory()
        val existingCount = directory.listFiles()?.count { it.isFile && it.name.endsWith(FILE_EXTENSION) } ?: 0
        require(existingCount < MAX_NOTES) { "The vault has reached its note limit." }

        val note = Note(
            id = UUID.randomUUID().toString(),
            title = cleanTitle,
            body = body,
            updatedAtMillis = System.currentTimeMillis()
        )
        var plaintext: ByteArray? = null
        var encrypted: ByteArray? = null
        val target = recordFile(note.id)
        val temporary = File(directory, ".${note.id}.tmp")
        try {
            plaintext = serialize(note, titleBytes, bodyBytes)
            encrypted = encrypt(note.id, plaintext)
            FileOutputStream(temporary).use { output ->
                output.write(encrypted)
                output.fd.sync()
            }
            try {
                Files.move(temporary.toPath(), target.toPath(), StandardCopyOption.ATOMIC_MOVE)
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(temporary.toPath(), target.toPath())
            }
        } finally {
            temporary.delete()
            titleBytes.fill(0)
            bodyBytes.fill(0)
            plaintext?.fill(0)
            encrypted?.fill(0)
        }
        return note
    }

    @Synchronized
    fun deleteNote(id: String) {
        require(isValidId(id)) { "Invalid note identifier." }
        val target = recordFile(id)
        if (target.exists() && !target.delete()) {
            throw IllegalStateException("The encrypted note could not be deleted.")
        }
    }

    /** Cryptographically invalidates all vault records by deleting their key. */
    @Synchronized
    fun destroyVaultKey() {
        keyProvider.destroyKey()
        directory.listFiles()?.forEach { it.delete() }
    }

    private fun encrypt(id: String, plaintext: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
        val iv = cipher.iv
        check(iv.size == GCM_IV_BYTES) { "Unexpected AES-GCM IV length." }
        val header = makeHeader(iv)
        cipher.updateAAD(aad(id))
        val ciphertext = cipher.doFinal(plaintext)
        return try {
            ByteArrayOutputStream(header.size + ciphertext.size).use { output ->
                output.write(header)
                output.write(ciphertext)
                output.toByteArray()
            }
        } finally {
            ciphertext.fill(0)
        }
    }

    private fun decryptNote(file: File): Note {
        val id = file.name.removeSuffix(FILE_EXTENSION)
        if (!isValidId(id)) throw IllegalStateException("Vault contains an invalid record name.")
        val packed = file.readBytes()
        if (packed.size < HEADER_BYTES + GCM_TAG_BYTES || packed.size > MAX_RECORD_BYTES) {
            throw IllegalStateException("Vault record has an invalid size.")
        }
        val header = packed.copyOfRange(0, HEADER_BYTES)
        if (!header.copyOfRange(0, MAGIC.size).contentEquals(MAGIC)) {
            throw IllegalStateException("Vault record format is not recognised.")
        }
        if (header[MAGIC.size] != FORMAT_VERSION) {
            throw IllegalStateException("Vault record version is not supported.")
        }
        val iv = header.copyOfRange(MAGIC.size + 1, HEADER_BYTES)
        if (iv.size != GCM_IV_BYTES) throw IllegalStateException("Vault record IV is invalid.")
        val ciphertext = packed.copyOfRange(HEADER_BYTES, packed.size)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(GCM_TAG_BITS, iv))
        cipher.updateAAD(aad(id))
        val plaintext = try {
            cipher.doFinal(ciphertext)
        } catch (failure: Exception) {
            throw IllegalStateException("Vault integrity verification failed.", failure)
        } finally {
            packed.fill(0)
            ciphertext.fill(0)
        }
        return try {
            deserialize(id, plaintext)
        } finally {
            plaintext.fill(0)
        }
    }

    private fun serialize(note: Note, title: ByteArray, body: ByteArray): ByteArray =
        ByteArrayOutputStream().use { buffer ->
            DataOutputStream(buffer).use { output ->
                output.writeLong(note.updatedAtMillis)
                output.writeShort(title.size)
                output.write(title)
                output.writeInt(body.size)
                output.write(body)
            }
            buffer.toByteArray()
        }

    private fun deserialize(id: String, plaintext: ByteArray): Note {
        DataInputStream(ByteArrayInputStream(plaintext)).use { input ->
            val updatedAt = input.readLong()
            val titleSize = input.readUnsignedShort()
            if (titleSize !in 1..MAX_TITLE_BYTES || titleSize > input.available()) {
                throw IllegalStateException("Vault title length is invalid.")
            }
            val titleBytes = ByteArray(titleSize)
            input.readFully(titleBytes)
            val bodySize = input.readInt()
            if (bodySize !in 0..MAX_BODY_BYTES || bodySize != input.available()) {
                throw IllegalStateException("Vault note length is invalid.")
            }
            val bodyBytes = ByteArray(bodySize)
            input.readFully(bodyBytes)
            val decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
            try {
                val title = decoder.decode(ByteBuffer.wrap(titleBytes)).toString()
                val body = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bodyBytes)).toString()
                return Note(id, title, body, updatedAt)
            } finally {
                titleBytes.fill(0)
                bodyBytes.fill(0)
            }
        }
    }

    private fun getOrCreateKey(): SecretKey = keyProvider.getOrCreateKey()

    private fun ensureDirectory() {
        if (!directory.exists() && !directory.mkdirs()) {
            throw IllegalStateException("The private vault directory is unavailable.")
        }
        if (!directory.isDirectory) throw IllegalStateException("The private vault path is invalid.")
    }

    private fun recordFile(id: String): File {
        require(isValidId(id)) { "Invalid note identifier." }
        return File(directory, "$id$FILE_EXTENSION")
    }

    private fun aad(id: String): ByteArray = MAGIC + byteArrayOf(FORMAT_VERSION) + id.toByteArray(StandardCharsets.UTF_8)

    private fun makeHeader(iv: ByteArray): ByteArray = MAGIC + byteArrayOf(FORMAT_VERSION) + iv

    private fun isValidId(id: String): Boolean = try {
        UUID.fromString(id).toString() == id
    } catch (_: IllegalArgumentException) {
        false
    }

    private companion object {
        const val VAULT_DIRECTORY = "private-vault-v1"
        const val FILE_EXTENSION = ".kvl"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val FORMAT_VERSION: Byte = 1
        const val GCM_IV_BYTES = 12
        const val GCM_TAG_BITS = 128
        const val GCM_TAG_BYTES = 16
        const val MAX_TITLE_CHARS = 100
        const val MAX_TITLE_BYTES = 512
        const val MAX_BODY_BYTES = 256 * 1024
        const val MAX_RECORD_BYTES = MAX_BODY_BYTES + 1024
        const val MAX_NOTES = 100
        const val HEADER_BYTES = 8 + 1 + GCM_IV_BYTES
        val MAGIC = byteArrayOf(0x4B, 0x45, 0x45, 0x4C, 0x56, 0x4C, 0x54, 0x31) // KEELVLT1
    }
}
