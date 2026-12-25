package com.authenticguard.app.security;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Creates the exact, versioned byte representation that an issuer signs.
 *
 * Format: AG1|documentId|issuedAtEpochSeconds|amountMinorUnits|currency
 * The format is deliberately ASCII-only and rejects delimiter injection.
 */
public final class CanonicalDocumentPayload {
    private static final Pattern DOCUMENT_ID = Pattern.compile("[A-Z0-9][A-Z0-9_-]{0,39}");
    private static final Pattern CURRENCY = Pattern.compile("[A-Z]{3}");

    private CanonicalDocumentPayload() {
        // Utility class.
    }

    public static byte[] encode(String documentId,
                                long issuedAtEpochSeconds,
                                long amountMinorUnits,
                                String currency) {
        if (documentId == null || !DOCUMENT_ID.matcher(documentId).matches()) {
            throw new IllegalArgumentException("Invalid document identifier");
        }
        if (issuedAtEpochSeconds <= 0) {
            throw new IllegalArgumentException("Issue time must be positive");
        }
        if (amountMinorUnits < 0) {
            throw new IllegalArgumentException("Amount cannot be negative");
        }
        if (currency == null || !CURRENCY.matcher(currency).matches()) {
            throw new IllegalArgumentException("Currency must be a three-letter uppercase code");
        }

        String canonical = String.format(Locale.ROOT, "AG1|%s|%d|%d|%s",
                documentId, issuedAtEpochSeconds, amountMinorUnits, currency);
        return canonical.getBytes(StandardCharsets.US_ASCII);
    }
}
