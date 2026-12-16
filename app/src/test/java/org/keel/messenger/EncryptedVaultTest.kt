package org.keel.messenger

import java.io.File
import java.nio.charset.StandardCharsets
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.Rule

class EncryptedVaultTest {
    @get:Rule
    val temporaryFolder = TemporaryFolder()

    @Test
    fun noteRoundTripsAndPlaintextIsNotStored() {
        val directory = temporaryFolder.newFolder("vault")
        val vault = EncryptedVault(directory, TestKeyProvider())

        val saved = vault.saveNote("Private title", "A message that must never be written in plaintext.")
        val file = File(directory, "${saved.id}.kvl")
        val raw = String(file.readBytes(), StandardCharsets.ISO_8859_1)

        assertFalse(raw.contains("Private title"))
        assertFalse(raw.contains("A message that must never be written in plaintext."))
        assertEquals(saved, vault.listNotes().single())
    }

    @Test
    fun tamperingWithCiphertextFailsIntegrityVerification() {
        val directory = temporaryFolder.newFolder("tampered-vault")
        val vault = EncryptedVault(directory, TestKeyProvider())
        val saved = vault.saveNote("Integrity", "This record is authenticated.")
        val file = File(directory, "${saved.id}.kvl")
        val bytes = file.readBytes()
        bytes[bytes.lastIndex] = (bytes.last().toInt() xor 0x01).toByte()
        file.writeBytes(bytes)

        var failedClosed = false
        try {
            vault.listNotes()
        } catch (_: IllegalStateException) {
            failedClosed = true
        }
        assertTrue("Modified ciphertext must not be returned as a note", failedClosed)
    }

    @Test
    fun deletingANoteRemovesItFromTheVault() {
        val directory = temporaryFolder.newFolder("delete-vault")
        val vault = EncryptedVault(directory, TestKeyProvider())
        val saved = vault.saveNote("Temporary", "Remove me")

        vault.deleteNote(saved.id)

        assertTrue(vault.listNotes().isEmpty())
        assertFalse(File(directory, "${saved.id}.kvl").exists())
    }

    @Test
    fun rejectsBlankTitlesAndOversizedBodies() {
        val vault = EncryptedVault(temporaryFolder.newFolder("limits-vault"), TestKeyProvider())

        assertRejected { vault.saveNote("   ", "body") }
        assertRejected { vault.saveNote("Too large", "x".repeat(256 * 1024 + 1)) }
    }

    @Test
    fun rejectsPathTraversalIdentifiers() {
        val vault = EncryptedVault(temporaryFolder.newFolder("id-vault"), TestKeyProvider())
        assertRejected { vault.deleteNote("../../outside") }
    }

    private fun assertRejected(action: () -> Unit) {
        var rejected = false
        try {
            action()
        } catch (_: IllegalArgumentException) {
            rejected = true
        }
        assertTrue("Input should be rejected", rejected)
    }

    private class TestKeyProvider : VaultKeyProvider {
        private val key: SecretKey = SecretKeySpec(ByteArray(32) { (it + 1).toByte() }, "AES")
        override fun getOrCreateKey(): SecretKey = key
        override fun destroyKey() = Unit
    }
}
