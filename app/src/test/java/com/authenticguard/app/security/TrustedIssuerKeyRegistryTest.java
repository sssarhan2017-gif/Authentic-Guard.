package com.authenticguard.app.security;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.HashMap;
import java.util.Map;

import org.junit.Test;

public class TrustedIssuerKeyRegistryTest {
    private KeyPair issuerKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(new ECGenParameterSpec("secp256r1"));
        return generator.generateKeyPair();
    }

    @Test
    public void returnsOnlyProvisionedKeysAndDefensiveCopies() throws Exception {
        byte[] encoded = issuerKey().getPublic().getEncoded();
        Map<String, byte[]> supplied = new HashMap<>();
        supplied.put("ISSUER-01", encoded);
        TrustedIssuerKeyRegistry registry = TrustedIssuerKeyRegistry.fromTrustedKeys(supplied);

        byte[] first = registry.findTrustedPublicKey("ISSUER-01");
        assertArrayEquals(encoded, first);
        first[0] ^= 0x01;
        assertArrayEquals(encoded, registry.findTrustedPublicKey("ISSUER-01"));
        assertNull(registry.findTrustedPublicKey("UNKNOWN"));
        assertEquals(1, registry.size());

        encoded[0] ^= 0x01;
        assertArrayEquals(first[0] == encoded[0] ? encoded : issuerEncoded(supplied),
                registry.findTrustedPublicKey("ISSUER-01"));
    }

    private byte[] issuerEncoded(Map<String, byte[]> supplied) {
        // The registry must not expose the caller's mutable input array.
        return supplied.get("ISSUER-01");
    }

    @Test
    public void emptyRegistryNeverTrustsAnIssuer() {
        assertEquals(0, TrustedIssuerKeyRegistry.empty().size());
        assertNull(TrustedIssuerKeyRegistry.empty().findTrustedPublicKey("ISSUER-01"));
    }

    @Test(expected = IllegalArgumentException.class)
    public void rejectsMalformedEcPublicKey() {
        Map<String, byte[]> supplied = new HashMap<>();
        supplied.put("ISSUER-01", new byte[] {1, 2, 3});
        TrustedIssuerKeyRegistry.fromTrustedKeys(supplied);
    }

    @Test(expected = IllegalArgumentException.class)
    public void rejectsMalformedKeyIdentifier() throws Exception {
        Map<String, byte[]> supplied = new HashMap<>();
        supplied.put("issuer with spaces", issuerKey().getPublic().getEncoded());
        TrustedIssuerKeyRegistry.fromTrustedKeys(supplied);
    }
}
