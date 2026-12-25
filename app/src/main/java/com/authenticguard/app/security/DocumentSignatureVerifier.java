package com.authenticguard.app.security;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;

/**
 * Verifies an ECDSA/SHA-256 signature over the exact canonical payload bytes.
 *
 * The issuing system must retain the private key outside this application.
 * This class verifies authenticity only; it does not determine whether a
 * document has been revoked or previously used.
 */
public final class DocumentSignatureVerifier {
    private static final int MAX_PAYLOAD_BYTES = 64 * 1024;
    private static final int MAX_SIGNATURE_BYTES = 256;
    private static final int MAX_PUBLIC_KEY_BYTES = 512;

    private DocumentSignatureVerifier() {
        // Utility class.
    }

    /**
     * @param canonicalPayload exact UTF-8 bytes defined by the document format
     * @param signatureBytes DER-encoded ECDSA signature
     * @param encodedPublicKey EC public key in X.509 SubjectPublicKeyInfo form
     * @return true only when the signature verifies; false for malformed input
     */
    public static boolean verify(byte[] canonicalPayload,
                                 byte[] signatureBytes,
                                 byte[] encodedPublicKey) {
        if (canonicalPayload == null || canonicalPayload.length == 0
                || canonicalPayload.length > MAX_PAYLOAD_BYTES
                || signatureBytes == null || signatureBytes.length == 0
                || signatureBytes.length > MAX_SIGNATURE_BYTES
                || encodedPublicKey == null || encodedPublicKey.length == 0
                || encodedPublicKey.length > MAX_PUBLIC_KEY_BYTES) {
            return false;
        }

        try {
            KeyFactory keyFactory = KeyFactory.getInstance("EC");
            X509EncodedKeySpec keySpec = new X509EncodedKeySpec(encodedPublicKey);
            java.security.PublicKey publicKey = keyFactory.generatePublic(keySpec);

            Signature verifier = Signature.getInstance("SHA256withECDSA");
            verifier.initVerify(publicKey);
            verifier.update(canonicalPayload);
            return verifier.verify(signatureBytes);
        } catch (GeneralSecurityException | IllegalArgumentException exception) {
            return false;
        }
    }
}
