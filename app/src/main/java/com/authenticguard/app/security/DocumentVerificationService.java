package com.authenticguard.app.security;

/**
 * Verifies the cryptographic signature of a parsed document using a locally
 * trusted issuer-key registry. This deliberately does not claim revocation
 * or duplicate-use status; those require a separate status service/ledger.
 */
public final class DocumentVerificationService {
    public interface TrustedKeyRegistry {
        /** Returns an X.509-encoded EC public key, or null when keyId is not trusted. */
        byte[] findTrustedPublicKey(String keyId);
    }

    public enum Result {
        VALID_SIGNATURE,
        UNKNOWN_ISSUER_KEY,
        INVALID_SIGNATURE,
        MALFORMED_DOCUMENT
    }

    private final TrustedKeyRegistry keyRegistry;

    public DocumentVerificationService(TrustedKeyRegistry keyRegistry) {
        if (keyRegistry == null) throw new IllegalArgumentException("Key registry is required");
        this.keyRegistry = keyRegistry;
    }

    public Result verify(String encodedEnvelope) {
        final SignedDocumentEnvelope envelope;
        try {
            envelope = SignedDocumentEnvelope.parse(encodedEnvelope);
        } catch (IllegalArgumentException exception) {
            return Result.MALFORMED_DOCUMENT;
        }

        byte[] publicKey = keyRegistry.findTrustedPublicKey(envelope.getKeyId());
        if (publicKey == null || publicKey.length == 0) {
            return Result.UNKNOWN_ISSUER_KEY;
        }

        return DocumentSignatureVerifier.verify(envelope.getCanonicalPayload(),
                envelope.getSignature(), publicKey)
                ? Result.VALID_SIGNATURE : Result.INVALID_SIGNATURE;
    }
}
