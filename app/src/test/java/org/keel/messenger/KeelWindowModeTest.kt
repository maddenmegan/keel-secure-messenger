package org.keel.messenger

import org.junit.Assert.assertEquals
import org.junit.Test

class KeelWindowModeTest {
    @Test
    fun widthsBelow600dpUseCompactNavigation() {
        assertEquals(KeelWindowMode.COMPACT, resolveKeelWindowMode(0))
        assertEquals(KeelWindowMode.COMPACT, resolveKeelWindowMode(599))
    }

    @Test
    fun widthsFrom600dpTo839dpUseMediumNavigation() {
        assertEquals(KeelWindowMode.MEDIUM, resolveKeelWindowMode(600))
        assertEquals(KeelWindowMode.MEDIUM, resolveKeelWindowMode(720))
        assertEquals(KeelWindowMode.MEDIUM, resolveKeelWindowMode(839))
    }

    @Test
    fun widthsFrom840dpUseExpandedNavigation() {
        assertEquals(KeelWindowMode.EXPANDED, resolveKeelWindowMode(840))
        assertEquals(KeelWindowMode.EXPANDED, resolveKeelWindowMode(1024))
        assertEquals(KeelWindowMode.EXPANDED, resolveKeelWindowMode(1440))
    }
}
