package com.authenticguard.app.security;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;

import org.junit.Test;

public class DocumentSignatureVerifierTest {
    private KeyPair createKeyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    private byte[] sign(byte[] payload, KeyPair pair) throws Exception {
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(pair.getPrivate());
        signer.update(payload);
        return signer.sign();
    }

    @Test
    public void acceptsValidSignature() throws Exception {
        byte[] payload = "AG1|DOC-1001|2026-12-26|2500".getBytes(StandardCharsets.UTF_8);
        KeyPair pair = createKeyPair();

        assertTrue(DocumentSignatureVerifier.verify(
                payload, sign(payload, pair), pair.getPublic().getEncoded()));
    }

    @Test
    public void rejectsChangedPayload() throws Exception {
        byte[] payload = "AG1|DOC-1001|2026-12-26|2500".getBytes(StandardCharsets.UTF_8);
        byte[] changed = "AG1|DOC-1001|2026-12-26|9500".getBytes(StandardCharsets.UTF_8);
        KeyPair pair = createKeyPair();

        assertFalse(DocumentSignatureVerifier.verify(
                changed, sign(payload, pair), pair.getPublic().getEncoded()));
    }

    @Test
    public void rejectsSignatureFromDifferentKey() throws Exception {
        byte[] payload = "AG1|DOC-1001".getBytes(StandardCharsets.UTF_8);
        KeyPair issuer = createKeyPair();
        KeyPair other = createKeyPair();

        assertFalse(DocumentSignatureVerifier.verify(
                payload, sign(payload, issuer), other.getPublic().getEncoded()));
    }

    @Test
    public void rejectsMalformedOrMissingInput() {
        assertFalse(DocumentSignatureVerifier.verify(null, new byte[]{1}, new byte[]{1}));
        assertFalse(DocumentSignatureVerifier.verify(new byte[]{1}, null, new byte[]{1}));
        assertFalse(DocumentSignatureVerifier.verify(new byte[]{1}, new byte[]{1}, null));
        assertFalse(DocumentSignatureVerifier.verify(new byte[]{1}, new byte[]{1}, new byte[]{1}));
        assertFalse(DocumentSignatureVerifier.verify(new byte[0], new byte[]{1}, new byte[]{1}));
    }
}
