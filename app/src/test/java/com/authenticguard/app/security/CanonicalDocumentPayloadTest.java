package com.authenticguard.app.security;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.fail;

import java.nio.charset.StandardCharsets;

import org.junit.Test;

public class CanonicalDocumentPayloadTest {
    @Test
    public void encodesStableVersionedAsciiPayload() {
        byte[] actual = CanonicalDocumentPayload.encode(
                "INV-2026-001", 1798329600L, 125050L, "YER");
        assertArrayEquals(
                "AG1|INV-2026-001|1798329600|125050|YER".getBytes(StandardCharsets.US_ASCII),
                actual);
    }

    @Test
    public void rejectsDelimiterAndNewlineInjection() {
        assertInvalid("INV|FAKE", 1L, 0L, "YER");
        assertInvalid("INV\nFAKE", 1L, 0L, "YER");
    }

    @Test
    public void rejectsInvalidTimeAmountAndCurrency() {
        assertInvalid("INV-1", 0L, 0L, "YER");
        assertInvalid("INV-1", 1L, -1L, "YER");
        assertInvalid("INV-1", 1L, 10L, "yer");
        assertInvalid("INV-1", 1L, 10L, "US");
    }

    @Test
    public void rejectsNullOrMalformedIdentifier() {
        assertInvalid(null, 1L, 0L, "YER");
        assertInvalid("", 1L, 0L, "YER");
        assertInvalid("contains space", 1L, 0L, "YER");
    }

    private void assertInvalid(String id, long issuedAt, long amount, String currency) {
        try {
            CanonicalDocumentPayload.encode(id, issuedAt, amount, currency);
            fail("Expected invalid payload input to be rejected");
        } catch (IllegalArgumentException expected) {
            // Expected.
        }
    }
}
