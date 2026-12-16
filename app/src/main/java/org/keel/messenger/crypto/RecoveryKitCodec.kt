package org.keel.messenger.crypto

import cash.z.ecc.android.bip39.Mnemonics.MnemonicCode
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * BIP-39 transport for KEEL's exact 32-byte Emergency Recovery Secret.
 *
 * Important: KEEL uses BIP-39 only as a checksummed human-readable encoding of
 * raw entropy. It must use toEntropy() when restoring. It must never call
 * MnemonicCode.toSeed(), because that PBKDF2 output is a different 64-byte value
 * and is not the Recovery Secret used by RecoveryEnvelopeCrypto.
 *
 * The upstream library uses mutable character arrays and exposes clear(). The
 * wrapper preserves that model as far as the Android UI permits. A UI may still
 * create short-lived String instances when rendering individual words; those
 * cannot be reliably zeroized by the JVM and must never be logged or persisted.
 */
object RecoveryKitCodec {
    const val WORD_COUNT = 24
    const val SECRET_BYTES = 32
    private const val MAX_WORD_CHARS = 32
    private const val MAX_PHRASE_CHARS = WORD_COUNT * MAX_WORD_CHARS + WORD_COUNT - 1

    /**
     * Creates a one-time setup session from fresh CSPRNG entropy. The returned
     * session owns the raw secret until close() and can create its encrypted
     * server envelope without exposing the secret to the caller.
     */
    @JvmStatic
    fun beginSetup(random: SecureRandom): RecoveryKitSetupSession {
        requireNotNull(random) { "A cryptographically secure random source is required." }
        val secret = RecoveryEnvelopeCrypto.newRecoverySecret(random)
        var code: MnemonicCode? = null
        val entropyForCodec = secret.clone()
        try {
            code = MnemonicCode(entropyForCodec)
            check(code.wordCount == WORD_COUNT && code.languageCode == "en") {
                "BIP-39 implementation returned an unexpected word count or language."
            }
            val decoded = code.toEntropy()
            try {
                check(decoded.size == SECRET_BYTES && MessageDigest.isEqual(secret, decoded)) {
                    "BIP-39 implementation did not preserve the original recovery entropy."
                }
            } finally {
                decoded.fill(0)
                // The library has already constructed its mnemonic representation.
                // Erase our caller-owned entropy copy only after the exact round-trip check.
                entropyForCodec.fill(0)
            }
            return RecoveryKitSetupSession(code, secret, chooseVerificationPositions(random))
        } catch (failure: Throwable) {
            code?.clear()
            entropyForCodec.fill(0)
            secret.fill(0)
            throw failure
        }
    }

    private fun chooseVerificationPositions(random: SecureRandom): IntArray {
        val positions = IntArray(3)
        var count = 0
        val sample = ByteArray(1)
        try {
            while (count < positions.size) {
                random.nextBytes(sample)
                val value = sample[0].toInt() and 0xff
                // Rejection sampling avoids modulo bias for 256 -> 24 mapping.
                if (value >= 240) continue
                val candidate = value % WORD_COUNT
                if (positions.take(count).none { it == candidate }) {
                    positions[count++] = candidate
                }
            }
            return positions
        } finally {
            sample.fill(0)
        }
    }

    /**
     * Validates and consumes exactly 24 English BIP-39 words, returning the
     * original 32-byte entropy. All supplied word arrays are cleared in finally.
     * The returned byte array is owned by the caller and must be cleared after
     * RecoveryEnvelopeCrypto.unwrap() finishes.
     */
    @JvmStatic
    fun restoreEntropy(words: List<CharArray>): ByteArray {
        var phrase: CharArray? = null
        var mnemonic: MnemonicCode? = null
        try {
            require(words.size == WORD_COUNT) { "A KEEL Recovery Kit must contain exactly 24 words." }
            var totalChars = WORD_COUNT - 1
            for (word in words) {
                require(word.isNotEmpty() && word.size <= MAX_WORD_CHARS) {
                    "Recovery Kit contains an invalid word length."
                }
                for (character in word) {
                    require(character in 'a'..'z') {
                        "Recovery Kit words must use lowercase English letters only."
                    }
                }
                totalChars += word.size
            }
            require(totalChars <= MAX_PHRASE_CHARS) { "Recovery Kit phrase is too long." }

            val joinedPhrase = CharArray(totalChars)
            phrase = joinedPhrase
            var offset = 0
            words.forEachIndexed { index, word ->
                word.copyInto(joinedPhrase, destinationOffset = offset)
                offset += word.size
                if (index != words.lastIndex) joinedPhrase[offset++] = ' '
            }

            mnemonic = MnemonicCode(joinedPhrase)
            mnemonic.validate() // word-list membership and BIP-39 checksum
            val entropy = mnemonic.toEntropy()
            if (entropy.size != SECRET_BYTES) {
                entropy.fill(0)
                throw IllegalArgumentException("Recovery Kit did not decode to 256-bit entropy.")
            }
            return entropy
        } finally {
            mnemonic?.clear()
            phrase?.fill('\u0000')
            words.forEach { it.fill('\u0000') }
        }
    }
}

/**
 * Short-lived setup object. Close it immediately after the user has verified
 * the words and the encrypted envelope has been created/uploaded.
 */
class RecoveryKitSetupSession internal constructor(
    private val mnemonic: MnemonicCode,
    private val recoverySecret: ByteArray,
    private val requiredVerificationPositions: IntArray
) : AutoCloseable {
    private val verifiedPositions = HashSet<Int>()
    private var closed = false

    /** Returns fresh mutable copies. The caller must clear every returned word. */
    @Synchronized
    fun copyWordsForDisplay(): List<CharArray> {
        ensureOpen()
        val words = ArrayList<CharArray>(RecoveryKitCodec.WORD_COUNT)
        try {
            mnemonic.forEach { word -> words.add(word.toCharArray()) }
            check(words.size == RecoveryKitCodec.WORD_COUNT) {
                "BIP-39 library returned an unexpected number of words."
            }
            return words
        } catch (failure: Throwable) {
            words.forEach { it.fill('\u0000') }
            throw failure
        }
    }

    /** Returns the three randomly selected 0-based word positions to verify. */
    @Synchronized
    fun verificationPositions(): IntArray {
        ensureOpen()
        return requiredVerificationPositions.clone()
    }

    /**
     * Checks one requested word. The supplied candidate buffer is always
     * cleared. The encrypted envelope cannot be created until all three
     * selected positions have been confirmed.
     */
    @Synchronized
    fun verifyWordAt(position: Int, candidate: CharArray): Boolean {
        try {
            ensureOpen()
            if (requiredVerificationPositions.none { it == position }
                || candidate.isEmpty() || candidate.size > 32) {
                return false
            }
            var found = false
            var index = 0
            for (word in mnemonic) {
                if (index == position) {
                    val expected = word.toCharArray()
                    try {
                        found = candidate.contentEquals(expected)
                    } finally {
                        expected.fill(0.toChar())
                    }
                    break
                }
                index++
            }
            if (found) verifiedPositions.add(position) else verifiedPositions.remove(position)
            return found
        } finally {
            candidate.fill('\u0000')
        }
    }

    /** Creates the encrypted envelope; the raw Recovery Secret never leaves this object. */
    @Synchronized
    @Throws(java.security.GeneralSecurityException::class)
    fun createEnvelope(
        accountId: String,
        keyVersion: Int,
        bundle: AccountRecoveryKeyBundle,
        random: SecureRandom
    ): RecoveryEnvelopeCrypto.Envelope {
        ensureOpen()
        check(requiredVerificationPositions.all { verifiedPositions.contains(it) }) {
            "Verify the selected Recovery Kit words before creating the recovery envelope."
        }
        return RecoveryEnvelopeCrypto.wrap(accountId, keyVersion, bundle, recoverySecret, random)
    }

    @Synchronized
    override fun close() {
        if (closed) return
        mnemonic.clear()
        recoverySecret.fill(0)
        requiredVerificationPositions.fill(-1)
        verifiedPositions.clear()
        closed = true
    }

    private fun ensureOpen() {
        check(!closed) { "Recovery Kit setup session has been cleared." }
    }
}
