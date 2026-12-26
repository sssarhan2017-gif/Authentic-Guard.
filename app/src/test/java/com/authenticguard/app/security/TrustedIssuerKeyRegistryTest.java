package com.authenticguard.app.security;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.spec.ECGenParameterSpec;
import java.util.Arrays;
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
        byte[] original = issuerKey().getPublic().getEncoded();
        byte[] expected = Arrays.copyOf(original, original.length);
        Map<String, byte[]> supplied = new HashMap<>();
        supplied.put("ISSUER-01", original);
        TrustedIssuerKeyRegistry registry = TrustedIssuerKeyRegistry.fromTrustedKeys(supplied);

        byte[] returned = registry.findTrustedPublicKey("ISSUER-01");
        assertArrayEquals(expected, returned);
        returned[0] ^= 0x01;
        original[0] ^= 0x01;

        assertArrayEquals(expected, registry.findTrustedPublicKey("ISSUER-01"));
        assertNull(registry.findTrustedPublicKey("UNKNOWN"));
        assertEquals(1, registry.size());
    }

    @Test
    public void rotatedKeysCanShareOneStableIssuerIdentity() throws Exception {
        Map<String, TrustedIssuerKeyRegistry.TrustedIssuerKey> supplied = new HashMap<>();
        supplied.put("KEY_OLD", new TrustedIssuerKeyRegistry.TrustedIssuerKey(
                "ORG_01", issuerKey().getPublic().getEncoded()));
        supplied.put("KEY_NEW", new TrustedIssuerKeyRegistry.TrustedIssuerKey(
                "ORG_01", issuerKey().getPublic().getEncoded()));

        TrustedIssuerKeyRegistry registry =
                TrustedIssuerKeyRegistry.fromTrustedIssuers(supplied);

        assertEquals("ORG_01", registry.findTrustedIssuerId("KEY_OLD"));
        assertEquals("ORG_01", registry.findTrustedIssuerId("KEY_NEW"));
        assertNull(registry.findTrustedIssuerId("UNKNOWN_KEY"));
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
