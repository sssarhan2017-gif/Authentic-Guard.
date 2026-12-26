package com.authenticguard.app.security;

import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.spec.X509EncodedKeySpec;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Immutable allow-list of issuer EC public keys.
 *
 * Production keys must be provisioned from an independently authenticated
 * source. Never populate this registry from an unsigned QR payload.
 */
public final class TrustedIssuerKeyRegistry implements DocumentVerificationService.TrustedKeyRegistry {
    private static final Pattern KEY_ID = Pattern.compile("[A-Z0-9][A-Z0-9._-]{0,63}");
    private static final TrustedIssuerKeyRegistry EMPTY =
            new TrustedIssuerKeyRegistry(Collections.<String, byte[]>emptyMap());

    private final Map<String, byte[]> keys;

    private TrustedIssuerKeyRegistry(Map<String, byte[]> trustedKeys) {
        Map<String, byte[]> copy = new HashMap<>();
        for (Map.Entry<String, byte[]> entry : trustedKeys.entrySet()) {
            String keyId = entry.getKey();
            byte[] encoded = entry.getValue();
            if (keyId == null || !KEY_ID.matcher(keyId).matches()) {
                throw new IllegalArgumentException("Invalid trusted key identifier");
            }
            if (encoded == null || encoded.length == 0 || encoded.length > 512) {
                throw new IllegalArgumentException("Invalid trusted public key");
            }
            validateEcPublicKey(encoded);
            copy.put(keyId, encoded.clone());
        }
        keys = Collections.unmodifiableMap(copy);
    }

    /** Creates an immutable registry from keys authenticated by the application operator. */
    public static TrustedIssuerKeyRegistry fromTrustedKeys(Map<String, byte[]> trustedKeys) {
        if (trustedKeys == null) throw new IllegalArgumentException("Trusted keys are required");
        return new TrustedIssuerKeyRegistry(trustedKeys);
    }

    /** Empty by design until real issuer public keys are authenticated and provisioned. */
    public static TrustedIssuerKeyRegistry empty() {
        return EMPTY;
    }

    @Override
    public byte[] findTrustedPublicKey(String keyId) {
        byte[] encoded = keys.get(keyId);
        return encoded == null ? null : encoded.clone();
    }

    public int size() {
        return keys.size();
    }

    private static void validateEcPublicKey(byte[] encoded) {
        try {
            PublicKey key = KeyFactory.getInstance("EC")
                    .generatePublic(new X509EncodedKeySpec(encoded));
            if (!"EC".equalsIgnoreCase(key.getAlgorithm())) {
                throw new IllegalArgumentException("Trusted key must use EC");
            }
        } catch (java.security.GeneralSecurityException exception) {
            throw new IllegalArgumentException("Malformed EC public key", exception);
        }
    }
}
