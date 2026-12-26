package com.authenticguard.app.security;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;

import org.junit.Test;

public class StatusResponseVerifierTest {
    private KeyPair pair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    private byte[] signed(KeyPair pair, String nonce, String status) throws Exception {
        String canonical = "{\"payload\":{\"checkedAt\":\"2026-12-26T10:00:00+00:00\","
                + "\"documentId\":\"DOC-1\",\"envelopeHash\":\"HASH_123456789012345678901234567890\","
                + "\"issuerId\":\"ISSUER_1\",\"nonce\":\"" + nonce + "\","
                + "\"status\":\"" + status + "\"},\"serviceKeyId\":\"STATUS_KEY_1\","
                + "\"signatureAlgorithm\":\"SHA256withECDSA\"}";
        Signature signer = Signature.getInstance("SHA256withECDSA");
        signer.initSign(pair.getPrivate());
        signer.update(canonical.getBytes(StandardCharsets.UTF_8));
        return signer.sign();
    }

    private boolean verify(KeyPair pair, byte[] signature, String nonce, String status) {
        return StatusResponseVerifier.verify(status, "ISSUER_1", "DOC-1",
                "HASH_123456789012345678901234567890", "2026-12-26T10:00:00+00:00",
                nonce, "STATUS_KEY_1", "SHA256withECDSA", signature,
                pair.getPublic().getEncoded(), "STATUS_KEY_1", "nonce-1234567890123456",
                "ISSUER_1", "DOC-1", "HASH_123456789012345678901234567890");
    }

    @Test public void acceptsValidSignedResponse() throws Exception {
        KeyPair pair = pair();
        assertTrue(verify(pair, signed(pair, "nonce-1234567890123456", "ISSUED"),
                "nonce-1234567890123456", "ISSUED"));
    }

    @Test public void rejectsNonceMismatch() throws Exception {
        KeyPair pair = pair();
        assertFalse(verify(pair, signed(pair, "attacker-nonce-123456", "ISSUED"),
                "attacker-nonce-123456", "ISSUED"));
    }

    @Test public void rejectsChangedStatus() throws Exception {
        KeyPair pair = pair();
        assertFalse(verify(pair, signed(pair, "nonce-1234567890123456", "ISSUED"),
                "nonce-1234567890123456", "REDEEMED"));
    }

    @Test public void rejectsWrongPinnedKeyId() throws Exception {
        KeyPair pair = pair();
        byte[] signature = signed(pair, "nonce-1234567890123456", "ISSUED");
        assertFalse(StatusResponseVerifier.verify("ISSUED", "ISSUER_1", "DOC-1",
                "HASH_123456789012345678901234567890", "2026-12-26T10:00:00+00:00",
                "nonce-1234567890123456", "STATUS_KEY_1", "SHA256withECDSA",
                signature, pair.getPublic().getEncoded(), "UNTRUSTED_KEY",
                "nonce-1234567890123456", "ISSUER_1", "DOC-1",
                "HASH_123456789012345678901234567890"));
    }
}
