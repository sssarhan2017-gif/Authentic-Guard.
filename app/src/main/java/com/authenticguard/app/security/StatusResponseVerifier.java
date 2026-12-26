package com.authenticguard.app.security;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;

/**
 * Verifies the exact canonical response format emitted by the status service.
 * The service public key and key ID must be pinned from an authenticated release.
 */
public final class StatusResponseVerifier {
    public static final String ALGORITHM = "SHA256withECDSA";

    private StatusResponseVerifier() { }

    public static boolean verify(String status, String issuerId, String documentId,
            String envelopeHash, String checkedAt, String nonce, String serviceKeyId,
            String signatureAlgorithm, byte[] signatureBytes, byte[] encodedPublicKey,
            String expectedServiceKeyId, String expectedNonce, String expectedIssuerId,
            String expectedDocumentId, String expectedEnvelopeHash) {
        if (!ALGORITHM.equals(signatureAlgorithm)
                || !same(serviceKeyId, expectedServiceKeyId)
                || !same(nonce, expectedNonce)
                || !same(issuerId, expectedIssuerId)
                || !same(documentId, expectedDocumentId)
                || !same(envelopeHash, expectedEnvelopeHash)
                || !isAllowedStatus(status)
                || checkedAt == null || checkedAt.isEmpty()
                || signatureBytes == null || signatureBytes.length == 0
                || signatureBytes.length > 256
                || encodedPublicKey == null || encodedPublicKey.length == 0
                || encodedPublicKey.length > 512) {
            return false;
        }

        String canonical = "{\"payload\":{"
                + "\"checkedAt\":" + quote(checkedAt) + ","
                + "\"documentId\":" + quote(documentId) + ","
                + "\"envelopeHash\":" + quote(envelopeHash) + ","
                + "\"issuerId\":" + quote(issuerId) + ","
                + "\"nonce\":" + quote(nonce) + ","
                + "\"status\":" + quote(status)
                + "},\"serviceKeyId\":" + quote(serviceKeyId)
                + ",\"signatureAlgorithm\":\"SHA256withECDSA\"}";
        try {
            java.security.PublicKey key = KeyFactory.getInstance("EC")
                    .generatePublic(new X509EncodedKeySpec(encodedPublicKey));
            Signature verifier = Signature.getInstance(ALGORITHM);
            verifier.initVerify(key);
            verifier.update(canonical.getBytes(StandardCharsets.UTF_8));
            return verifier.verify(signatureBytes);
        } catch (GeneralSecurityException | IllegalArgumentException exception) {
            return false;
        }
    }

    private static boolean isAllowedStatus(String status) {
        return "UNKNOWN".equals(status) || "CONFLICT".equals(status)
                || "ISSUED".equals(status) || "REDEEMED".equals(status)
                || "REVOKED".equals(status);
    }

    private static boolean same(String actual, String expected) {
        return actual != null && expected != null && actual.equals(expected);
    }

    private static String quote(String value) {
        if (value == null) throw new IllegalArgumentException("Null signed field");
        StringBuilder out = new StringBuilder(value.length() + 2).append('"');
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '"': out.append("\\\""); break;
                case '\\\\': out.append("\\\\\\\\"); break;
                case '\\b': out.append("\\\\b"); break;
                case '\\f': out.append("\\\\f"); break;
                case '\\n': out.append("\\\\n"); break;
                case '\\r': out.append("\\\\r"); break;
                case '\\t': out.append("\\\\t"); break;
                default:
                    if (c < 0x20) {
                        out.append(String.format(java.util.Locale.ROOT, "\\\\u%04x", (int) c));
                    } else {
                        out.append(c);
                    }
            }
        }
        return out.append('"').toString();
    }
}
