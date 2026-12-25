package com.authenticguard.app.security;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.regex.Pattern;

/**
 * Parses a compact signed-document QR payload.
 * Wire format: AG1|documentId|issuedAtEpochSeconds|amountMinorUnits|currency|keyId|signatureBase64
 *
 * The signature covers only the canonical first five fields, as defined by
 * CanonicalDocumentPayload. keyId selects a locally trusted issuer public key.
 */
public final class SignedDocumentEnvelope {
    private static final int MAX_ENVELOPE_CHARS = 4096;
    private static final Pattern KEY_ID = Pattern.compile("[A-Z0-9][A-Z0-9._-]{0,63}");
    private static final Pattern BASE64 = Pattern.compile("[A-Za-z0-9+/]+={0,2}");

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
        if (!KEY_ID.matcher(fields[5]).matches()
                || fields[6].isEmpty() || !BASE64.matcher(fields[6]).matches()) {
            throw new IllegalArgumentException("Invalid key identifier or signature encoding");
        }
        try {
            long issuedAt = Long.parseLong(fields[2]);
            long amount = Long.parseLong(fields[3]);
            byte[] payload = CanonicalDocumentPayload.encode(fields[1], issuedAt, amount, fields[4]);
            byte[] signature = Base64.getDecoder().decode(fields[6]);
            if (signature.length == 0 || signature.length > 256) {
                throw new IllegalArgumentException("Invalid signature length");
            }
            return new SignedDocumentEnvelope(fields[1], issuedAt, amount, fields[4],
                    fields[5], signature, payload);
        } catch (NumberFormatException exception) {
            throw new IllegalArgumentException("Invalid numeric field", exception);
        }
    }

    public String getDocumentId() { return documentId; }
    public long getIssuedAtEpochSeconds() { return issuedAtEpochSeconds; }
    public long getAmountMinorUnits() { return amountMinorUnits; }
    public String getCurrency() { return currency; }
    public String getKeyId() { return keyId; }
    public byte[] getSignature() { return signature.clone(); }
    public byte[] getCanonicalPayload() { return canonicalPayload.clone(); }
}
