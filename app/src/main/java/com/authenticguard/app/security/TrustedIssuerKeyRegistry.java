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
 * Production keys must be provisioned from an independently authenticated source.
 * Never populate this registry from an unsigned QR payload.
 */
public final class TrustedIssuerKeyRegistry implements DocumentVerificationService.TrustedKeyRegistry {
    private static final Pattern IDENTIFIER = Pattern.compile("[A-Z0-9][A-Z0-9._-]{0,63}");
    private static final TrustedIssuerKeyRegistry EMPTY =
            new TrustedIssuerKeyRegistry(Collections.<String, TrustedIssuerKey>emptyMap());

    private final Map<String, TrustedIssuerKey> keys;

    private TrustedIssuerKeyRegistry(Map<String, TrustedIssuerKey> trustedKeys) {
        Map<String, TrustedIssuerKey> copy = new HashMap<>();
        for (Map.Entry<String, TrustedIssuerKey> entry : trustedKeys.entrySet()) {
            String keyId = entry.getKey();
            TrustedIssuerKey trusted = entry.getValue();
            if (!isIdentifier(keyId) || trusted == null || !isIdentifier(trusted.issuerId)) {
                throw new IllegalArgumentException("Invalid issuer or key identifier");
            }
            validateEcPublicKey(trusted.encodedPublicKey);
            copy.put(keyId, new TrustedIssuerKey(trusted.issuerId, trusted.encodedPublicKey));
        }
        keys = Collections.unmodifiableMap(copy);
    }

    /**
     * Compatibility factory. Here issuerId defaults to keyId, so key rotation
     * continuity requires fromTrustedIssuers() with an explicitly stable issuerId.
     */
    public static TrustedIssuerKeyRegistry fromTrustedKeys(Map<String, byte[]> trustedKeys) {
        if (trustedKeys == null) throw new IllegalArgumentException("Trusted keys are required");
        Map<String, TrustedIssuerKey> mapped = new HashMap<>();
        for (Map.Entry<String, byte[]> entry : trustedKeys.entrySet()) {
            mapped.put(entry.getKey(), new TrustedIssuerKey(entry.getKey(), entry.getValue()));
        }
        return new TrustedIssuerKeyRegistry(mapped);
    }

    /** Creates a registry where multiple keyIds can belong to one stable issuerId. */
    public static TrustedIssuerKeyRegistry fromTrustedIssuers(
            Map<String, TrustedIssuerKey> trustedKeys) {
        if (trustedKeys == null) throw new IllegalArgumentException("Trusted keys are required");
        return new TrustedIssuerKeyRegistry(trustedKeys);
    }

    public static TrustedIssuerKeyRegistry empty() {
        return EMPTY;
    }

    @Override
    public byte[] findTrustedPublicKey(String keyId) {
        TrustedIssuerKey trusted = keys.get(keyId);
        return trusted == null ? null : trusted.encodedPublicKey.clone();
    }

    /** Returns the stable issuer identity associated with a trusted signing key. */
    public String findTrustedIssuerId(String keyId) {
        TrustedIssuerKey trusted = keys.get(keyId);
        return trusted == null ? null : trusted.issuerId;
    }

    public int size() {
        return keys.size();
    }

    private static boolean isIdentifier(String value) {
        return value != null && IDENTIFIER.matcher(value).matches();
    }

    private static void validateEcPublicKey(byte[] encoded) {
        if (encoded == null || encoded.length == 0 || encoded.length > 512) {
            throw new IllegalArgumentException("Invalid trusted public key");
        }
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

    /** Immutable issuer-key association. */
    public static final class TrustedIssuerKey {
        private final String issuerId;
        private final byte[] encodedPublicKey;

        public TrustedIssuerKey(String issuerId, byte[] encodedPublicKey) {
            if (!isIdentifier(issuerId)) {
                throw new IllegalArgumentException("Invalid issuer identifier");
            }
            if (encodedPublicKey == null || encodedPublicKey.length == 0
                    || encodedPublicKey.length > 512) {
                throw new IllegalArgumentException("Invalid trusted public key");
            }
            this.issuerId = issuerId;
            this.encodedPublicKey = encodedPublicKey.clone();
        }
    }
}
