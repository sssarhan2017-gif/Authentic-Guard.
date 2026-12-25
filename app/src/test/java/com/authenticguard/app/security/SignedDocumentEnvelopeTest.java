package com.authenticguard.app.security;

import static org.junit.Assert.assertEquals;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.util.Base64;

import org.junit.Test;

public class SignedDocumentEnvelopeTest {
    private KeyPair createKeyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    private String signedEnvelope(KeyPair pair, long amount) throws Exception {
        byte[] payload = CanonicalDocumentPayload.encode("INV-2026-001", 1798329600L, amount, "YER");
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(pair.getPrivate());
        signer.update(payload);
        return "AG1|INV-2026-001|1798329600|" + amount + "|YER|ISSUER-01|"
                + Base64.getEncoder().encodeToString(signer.sign());
    }

    @Test
    public void parsesEnvelopeAndExposesCanonicalFields() throws Exception {
        SignedDocumentEnvelope envelope = SignedDocumentEnvelope.parse(signedEnvelope(createKeyPair(), 125050L));
        assertEquals("INV-2026-001", envelope.getDocumentId());
        assertEquals(1798329600L, envelope.getIssuedAtEpochSeconds());
        assertEquals(125050L, envelope.getAmountMinorUnits());
        assertEquals("YER", envelope.getCurrency());
        assertEquals("ISSUER-01", envelope.getKeyId());
    }

    @Test
    public void verifiesOnlyWhenIssuerKeyIsTrusted() throws Exception {
        KeyPair issuer = createKeyPair();
        String encoded = signedEnvelope(issuer, 125050L);
        DocumentVerificationService trusted = new DocumentVerificationService(
                keyId -> "ISSUER-01".equals(keyId) ? issuer.getPublic().getEncoded() : null);
        DocumentVerificationService unknown = new DocumentVerificationService(keyId -> null);

        assertEquals(DocumentVerificationService.Result.VALID_SIGNATURE, trusted.verify(encoded));
        assertEquals(DocumentVerificationService.Result.UNKNOWN_ISSUER_KEY, unknown.verify(encoded));
    }

    @Test
    public void rejectsTamperedEnvelopeAndMalformedInput() throws Exception {
        KeyPair issuer = createKeyPair();
        String encoded = signedEnvelope(issuer, 125050L);
        String tampered = encoded.replace("|125050|", "|925050|");
        DocumentVerificationService service = new DocumentVerificationService(
                keyId -> issuer.getPublic().getEncoded());

        assertEquals(DocumentVerificationService.Result.INVALID_SIGNATURE, service.verify(tampered));
        assertEquals(DocumentVerificationService.Result.MALFORMED_DOCUMENT, service.verify("AG1|broken"));
        assertEquals(DocumentVerificationService.Result.MALFORMED_DOCUMENT, service.verify(null));
    }

    @Test
    public void rejectsOversizedAndInvalidKeyIdentifier() {
        try {
            SignedDocumentEnvelope.parse("x".repeat(4097));
            throw new AssertionError("Oversized envelope accepted");
        } catch (IllegalArgumentException expected) {
            // Expected.
        }
        try {
            SignedDocumentEnvelope.parse("AG1|INV-1|1798329600|10|YER|bad key|AQ==");
            throw new AssertionError("Invalid key identifier accepted");
        } catch (IllegalArgumentException expected) {
            // Expected.
        }
    }
}
