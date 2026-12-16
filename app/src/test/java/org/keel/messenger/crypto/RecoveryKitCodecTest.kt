package org.keel.messenger.crypto

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom

class RecoveryKitCodecTest {
    @Test
    fun officialBip39ZeroEntropyVectorRestoresExact32Bytes() {
        // BIP-0039 English vector for 256-bit all-zero entropy:
        // 23 x "abandon" followed by "art".
        val words = MutableList(23) { "abandon".toCharArray() }
        words.add("art".toCharArray())

        val restored = RecoveryKitCodec.restoreEntropy(words)
        assertArrayEquals(ByteArray(32), restored)
        assertTrue(words.all { word -> word.all { it == '\u0000' } })
        restored.fill(0)
    }

    @Test
    fun setupAndRestoreRoundTripTheExactGeneratedSecret() {
        val deterministicSecret = ByteArray(32) { (it + 1).toByte() }
        val randomBytes = deterministicSecret + byteArrayOf(5, 6, 7)
        val setup = RecoveryKitCodec.beginSetup(FixedSecureRandom(randomBytes))
        val words = setup.copyWordsForDisplay()
        try {
            assertEquals(24, words.size)
            assertTrue(words.all { it.isNotEmpty() })
            verifySelectedWords(setup, words)
            val restored = RecoveryKitCodec.restoreEntropy(words)
            assertArrayEquals(deterministicSecret, restored)
            restored.fill(0)
        } finally {
            words.forEach { it.fill('\u0000') }
            setup.close()
            deterministicSecret.fill(0)
            randomBytes.fill(0)
        }
    }

    @Test
    fun checksumMutationIsRejectedAndInputIsCleared() {
        val words = MutableList(23) { "abandon".toCharArray() }
        words.add("abandon".toCharArray()) // valid word, wrong BIP-39 checksum

        expectFailure { RecoveryKitCodec.restoreEntropy(words) }
        assertTrue(words.all { word -> word.all { it == '\u0000' } })
    }

    @Test
    fun invalidWordCountIsRejectedAndInputIsCleared() {
        val words = MutableList(23) { "abandon".toCharArray() }
        expectFailure { RecoveryKitCodec.restoreEntropy(words) }
        assertTrue(words.all { word -> word.all { it == '\u0000' } })
    }

    @Test
    fun invalidWordAndUppercaseInputAreRejected() {
        val invalidWord = MutableList(23) { "abandon".toCharArray() }
        invalidWord.add("notaword".toCharArray())
        expectFailure { RecoveryKitCodec.restoreEntropy(invalidWord) }
        assertTrue(invalidWord.all { word -> word.all { it == '\u0000' } })

        val uppercase = MutableList(23) { "abandon".toCharArray() }
        uppercase.add("Art".toCharArray())
        expectFailure { RecoveryKitCodec.restoreEntropy(uppercase) }
        assertTrue(uppercase.all { word -> word.all { it == '\u0000' } })
    }

    @Test
    fun wrongWordOrderIsRejectedByChecksum() {
        val words = MutableList(23) { "abandon".toCharArray() }
        words.add("art".toCharArray())
        val first = words[0]
        words[0] = words[23]
        words[23] = first
        expectFailure { RecoveryKitCodec.restoreEntropy(words) }
    }

    @Test
    fun wrongSelectedWordIsRejectedAndCannotUnlockEnvelope() {
        val randomBytes = ByteArray(35) { (0x21 + it).toByte() }
        val setup = RecoveryKitCodec.beginSetup(FixedSecureRandom(randomBytes))
        val words = setup.copyWordsForDisplay()
        val bundle = AccountRecoveryKeyBundle.generate(SecureRandom())
        try {
            val position = setup.verificationPositions().first()
            val wrong = words[position].clone()
            wrong[0] = if (wrong[0] == 'a') 'b' else 'a'
            assertTrue(!setup.verifyWordAt(position, wrong))
            assertTrue(wrong.all { it == '\u0000' })

            var envelopeRejected = false
            try {
                setup.createEnvelope("acct_wrong_word_test", 1, bundle, SecureRandom())
            } catch (expected: IllegalStateException) {
                envelopeRejected = true
            }
            assertTrue(envelopeRejected)
        } finally {
            words.forEach { it.fill('\u0000') }
            bundle.close()
            setup.close()
            randomBytes.fill(0)
        }
    }

    @Test
    fun recoveryWordsUnlockTheExistingEncryptedAccountBundle() {
        val randomBytes = ByteArray(35) { (0x40 + it).toByte() }
        val setup = RecoveryKitCodec.beginSetup(FixedSecureRandom(randomBytes))
        val words = setup.copyWordsForDisplay()
        val originalBundle = AccountRecoveryKeyBundle.generate(SecureRandom())
        var restoredSecret: ByteArray? = null
        var restoredBundle: AccountRecoveryKeyBundle? = null
        try {
            var rejectedBeforeVerification = false
            try {
                setup.createEnvelope("acct_recovery_test", 1, originalBundle, SecureRandom())
            } catch (expected: IllegalStateException) {
                rejectedBeforeVerification = true
            }
            assertTrue(rejectedBeforeVerification)
            verifySelectedWords(setup, words)
            val envelope = setup.createEnvelope("acct_recovery_test", 1, originalBundle, SecureRandom())
            restoredSecret = RecoveryKitCodec.restoreEntropy(words)
            restoredBundle = RecoveryEnvelopeCrypto.unwrap("acct_recovery_test", 1, envelope, restoredSecret)

            val expected = originalBundle.encode()
            val actual = restoredBundle.encode()
            try {
                assertArrayEquals(expected, actual)
            } finally {
                expected.fill(0)
                actual.fill(0)
            }
        } finally {
            restoredSecret?.fill(0)
            restoredBundle?.close()
            originalBundle.close()
            words.forEach { it.fill('\u0000') }
            setup.close()
            randomBytes.fill(0)
        }
    }

    @Test
    fun setupSessionCannotBeUsedAfterClose() {
        val setup = RecoveryKitCodec.beginSetup(FixedSecureRandom(ByteArray(35) { index -> if (index < 32) 7 else (index - 32).toByte() }))
        setup.close()
        var rejected = false
        try {
            setup.copyWordsForDisplay()
        } catch (expected: IllegalStateException) {
            rejected = true
        }
        assertTrue(rejected)
    }

    private fun verifySelectedWords(setup: RecoveryKitSetupSession, words: List<CharArray>) {
        val positions = setup.verificationPositions()
        assertEquals(3, positions.size)
        assertEquals(3, positions.toSet().size)
        positions.forEach { position ->
            val candidate = words[position].clone()
            assertTrue(setup.verifyWordAt(position, candidate))
            assertTrue(candidate.all { it == '\u0000' })
        }
        positions.fill(-1)
    }

    private fun expectFailure(action: () -> Unit) {
        var failed = false
        try {
            action()
        } catch (expected: Exception) {
            failed = true
        }
        assertTrue("Expected malformed Recovery Kit to be rejected", failed)
    }

    private class FixedSecureRandom(private val source: ByteArray) : SecureRandom() {
        private var offset = 0

        override fun nextBytes(bytes: ByteArray) {
            require(offset + bytes.size <= source.size)
            source.copyInto(
                destination = bytes,
                destinationOffset = 0,
                startIndex = offset,
                endIndex = offset + bytes.size
            )
            offset += bytes.size
        }
    }
}
