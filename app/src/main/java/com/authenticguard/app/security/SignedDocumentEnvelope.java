package com.authenticguard.app.security;

import java.util.regex.Pattern;

/**
 * Parses a compact signed-document QR payload.
 * Wire format: AG1|documentId|issuedAtEpochSeconds|amountMinorUnits|currency|keyId|signatureBase64
 * The signature covers the canonical first five fields.
 */
public final class SignedDocumentEnvelope {
    private static final int MAX_ENVELOPE_CHARS = 4096;
    private static final Pattern KEY_ID = Pattern.compile("[A-Z0-9][A-Z0-9._-]{0,63}");
    private static final String BASE64_ALPHABET =
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    private final String documentId;
    private final long issuedAtEpochSeconds;
    private final long amountMinorUnits;
    private final String currency;
    private final String keyId;
    private final byte[] signature;
    private final byte[] canonicalPayload;

    private SignedDocumentEnvelope(String documentId, long issuedAtEpochSeconds,
            long amountMinorUnits, String currency, String keyId,
            byte[] signature, byte[] canonicalPayload) {
        this.documentId = documentId;
        this.issuedAtEpochSeconds = issuedAtEpochSeconds;
        this.amountMinorUnits = amountMinorUnits;
        this.currency = currency;
        this.keyId = keyId;
        this.signature = signature.clone();
        this.canonicalPayload = canonicalPayload.clone();
    }

    public static SignedDocumentEnvelope parse(String encoded) {
        if (encoded == null || encoded.isEmpty() || encoded.length() > MAX_ENVELOPE_CHARS) {
            throw new IllegalArgumentException("Invalid envelope size");
        }
        String[] fields = encoded.split("\\|", -1);
        if (fields.length != 7 || !"AG1".equals(fields[0])) {
            throw new IllegalArgumentException("Unsupported signed-document format");
        }
        if (!KEY_ID.matcher(fields[5]).matches()) {
            throw new IllegalArgumentException("Invalid issuer key identifier");
        }
        try {
            long issuedAt = Long.parseLong(fields[2]);
            long amount = Long.parseLong(fields[3]);
            if (!Long.toString(issuedAt).equals(fields[2])
                    || !Long.toString(amount).equals(fields[3])) {
                throw new IllegalArgumentException("Non-canonical numeric field");
            }
            byte[] payload = CanonicalDocumentPayload.encode(fields[1], issuedAt, amount, fields[4]);
            byte[] signature = decodeCanonicalBase64(fields[6]);
            if (signature.length == 0 || signature.length > 256) {
                throw new IllegalArgumentException("Invalid signature length");
            }
            return new SignedDocumentEnvelope(fields[1], issuedAt, amount, fields[4],
                    fields[5], signature, payload);
        } catch (NumberFormatException exception) {
            throw new IllegalArgumentException("Invalid numeric field", exception);
        }
    }

    /**
     * Strict Base64 decoder kept local to preserve minSdk 23 compatibility
     * without relying on java.util.Base64 (API 26+ on Android).
     */
    private static byte[] decodeCanonicalBase64(String value) {
        if (value == null || value.isEmpty() || value.length() > 344
                || (value.length() & 3) != 0) {
            throw new IllegalArgumentException("Invalid Base64 length");
        }
        int padding = value.endsWith("==") ? 2 : (value.endsWith("=") ? 1 : 0);
        int outputLength = (value.length() / 4) * 3 - padding;
        if (outputLength <= 0 || outputLength > 256) {
            throw new IllegalArgumentException("Invalid Base64 payload size");
        }

        byte[] output = new byte[outputLength];
        int outputIndex = 0;
        for (int i = 0; i < value.length(); i += 4) {
            boolean last = i + 4 == value.length();
            int c0 = decodeBase64Char(value.charAt(i));
            int c1 = decodeBase64Char(value.charAt(i + 1));
            char ch2 = value.charAt(i + 2);
            char ch3 = value.charAt(i + 3);
            int c2 = ch2 == '=' ? 0 : decodeBase64Char(ch2);
            int c3 = ch3 == '=' ? 0 : decodeBase64Char(ch3);

            if (ch2 == '=' && (!last || ch3 != '=' || padding != 2)) {
                throw new IllegalArgumentException("Invalid Base64 padding");
            }
            if (ch3 == '=' && (!last || padding != 1 && padding != 2)) {
                throw new IllegalArgumentException("Invalid Base64 padding");
            }
            if (!last && (ch2 == '=' || ch3 == '=')) {
                throw new IllegalArgumentException("Invalid Base64 padding");
            }
            if (last && padding == 2 && (c1 & 0x0F) != 0) {
                throw new IllegalArgumentException("Non-canonical Base64 bits");
            }
            if (last && padding == 1 && (c2 & 0x03) != 0) {
                throw new IllegalArgumentException("Non-canonical Base64 bits");
            }

            int bits = (c0 << 18) | (c1 << 12) | (c2 << 6) | c3;
            if (outputIndex < outputLength) output[outputIndex++] = (byte) (bits >>> 16);
            if (outputIndex < outputLength) output[outputIndex++] = (byte) (bits >>> 8);
            if (outputIndex < outputLength) output[outputIndex++] = (byte) bits;
        }
        return output;
    }

    private static int decodeBase64Char(char value) {
        int index = BASE64_ALPHABET.indexOf(value);
        if (index < 0) throw new IllegalArgumentException("Invalid Base64 character");
        return index;
    }

    public String getDocumentId() { return documentId; }
    public long getIssuedAtEpochSeconds() { return issuedAtEpochSeconds; }
    public long getAmountMinorUnits() { return amountMinorUnits; }
    public String getCurrency() { return currency; }
    public String getKeyId() { return keyId; }
    public byte[] getSignature() { return signature.clone(); }
    public byte[] getCanonicalPayload() { return canonicalPayload.clone(); }
    public String toWireValue() {
        return "AG1|" + documentId + "|" + issuedAtEpochSeconds + "|" + amountMinorUnits
                + "|" + currency + "|" + keyId + "|"
                + android.util.Base64.encodeToString(signature, android.util.Base64.NO_WRAP);
    }
}
