package com.authenticguard.app.security;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;

import org.junit.Test;

/** End-to-end cryptographic contract test for the canonical payload and verifier. */
public class SignedDocumentContractTest {
    @Test
    public void verifiesIssuedPayloadAndRejectsAlteredAmount() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair issuer = generator.generateKeyPair();

        byte[] issuedPayload = CanonicalDocumentPayload.encode(
                "INV-2026-001", 1798329600L, 125050L, "YER");

        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(issuer.getPrivate());
        signer.update(issuedPayload);
        byte[] signature = signer.sign();

        assertTrue(DocumentSignatureVerifier.verify(
                issuedPayload, signature, issuer.getPublic().getEncoded()));

        byte[] alteredPayload = CanonicalDocumentPayload.encode(
                "INV-2026-001", 1798329600L, 925050L, "YER");
        assertFalse(DocumentSignatureVerifier.verify(
                alteredPayload, signature, issuer.getPublic().getEncoded()));
    }
}
