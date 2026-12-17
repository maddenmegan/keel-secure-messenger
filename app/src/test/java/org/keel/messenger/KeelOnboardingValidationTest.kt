package org.keel.messenger

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class KeelOnboardingValidationTest {
    @Test
    fun usernameIsNormalizedForDisplayAndValidation() {
        assertEquals("riverstone_7", normalizeKeelUsername("  @RiverStone_7 "))
        assertTrue(isValidKeelUsername("RiverStone_7"))
        assertTrue(isValidKeelUsername("@river.stone"))
    }

    @Test
    fun usernameRejectsInvalidLengthAndCharacters() {
        assertFalse(isValidKeelUsername("ab"))
        assertFalse(isValidKeelUsername("7river"))
        assertFalse(isValidKeelUsername("river stone"))
        assertFalse(isValidKeelUsername("river!"))
        assertFalse(isValidKeelUsername("a".repeat(25)))
    }

    @Test
    fun phoneIsOptionalButMustUseInternationalFormatWhenProvided() {
        assertTrue(isValidKeelPhone(""))
        assertTrue(isValidKeelPhone("+8801712345678"))
        assertFalse(isValidKeelPhone("01712345678"))
        assertFalse(isValidKeelPhone("+880"))
        assertFalse(isValidKeelPhone("+0123456789"))
        assertFalse(isValidKeelPhone("+88017ABC45678"))
    }

    @Test
    fun phoneDiscoveryConsentMustBeReconfirmedAfterNumberChanges() {
        val existingPhone = "+8801712345678"
        assertTrue(shouldRetainKeelPhoneDiscoveryConsent(existingPhone, existingPhone, true))
        assertFalse(shouldRetainKeelPhoneDiscoveryConsent(existingPhone, "+8801812345678", true))
        assertFalse(shouldRetainKeelPhoneDiscoveryConsent(existingPhone, "", true))
        assertFalse(shouldRetainKeelPhoneDiscoveryConsent(existingPhone, "+880", true))
        assertFalse(shouldRetainKeelPhoneDiscoveryConsent("", existingPhone, false))
    }

    @Test
    fun phonePreviewMasksAllButLastFourDigits() {
        val masked = maskKeelPhone("+8801712345678")
        assertTrue(masked.endsWith("5678"))
        assertFalse(masked.contains("01712345678"))
        assertEquals("Not linked", maskKeelPhone(""))
        assertEquals("+••••5678", maskKeelPhone("+12345678"))
    }
}
