package com.authenticguard.app.security;

import static org.junit.Assert.assertEquals;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;

import org.junit.Test;

public class DocumentVerificationServiceTest {
    private KeyPair createIssuerKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    private String envelope(KeyPair pair, String id, long amount) throws Exception {
        byte[] payload = CanonicalDocumentPayload.encode(id, 1798329600L, amount, "YER");
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(pair.getPrivate());
        signer.update(payload);
        return "AG1|" + id + "|1798329600|" + amount + "|YER|ISSUER-01|"
                + Base64.getEncoder().encodeToString(signer.sign());
    }

    @Test
    public void acceptsSignatureOnlyWhenIssuerKeyIsTrusted() throws Exception {
        KeyPair issuer = createIssuerKey();
        DocumentVerificationService service = new DocumentVerificationService(
                keyId -> "ISSUER-01".equals(keyId) ? issuer.getPublic().getEncoded() : null);
        assertEquals(DocumentVerificationService.Result.VALID_SIGNATURE,
                service.verify(envelope(issuer, "INV-001", 125050L)));
    }

    @Test
    public void rejectsUnknownIssuerKey() throws Exception {
        KeyPair issuer = createIssuerKey();
        DocumentVerificationService service = new DocumentVerificationService(keyId -> null);
        assertEquals(DocumentVerificationService.Result.UNKNOWN_ISSUER_KEY,
                service.verify(envelope(issuer, "INV-001", 125050L)));
    }

    @Test
    public void rejectsTamperedAmount() throws Exception {
        KeyPair issuer = createIssuerKey();
        String valid = envelope(issuer, "INV-001", 125050L);
        String tampered = valid.replace("|125050|", "|925050|");
        DocumentVerificationService service = new DocumentVerificationService(
                keyId -> issuer.getPublic().getEncoded());
        assertEquals(DocumentVerificationService.Result.INVALID_SIGNATURE,
                service.verify(tampered));
    }

    @Test
    public void rejectsMalformedEnvelope() {
        DocumentVerificationService service = new DocumentVerificationService(keyId -> null);
        assertEquals(DocumentVerificationService.Result.MALFORMED_DOCUMENT,
                service.verify("AG1|broken"));
    }
}
