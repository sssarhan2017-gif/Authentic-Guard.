package com.authenticguard.app.security;

import android.util.Base64;

import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;

/** HTTPS status lookup. It fails closed unless a real endpoint and pinned service key are configured. */
public final class CentralStatusClient {
    private static final int MAX_RESPONSE_BYTES = 16 * 1024;
    private final String endpoint;
    private final String serviceKeyId;
    private final byte[] servicePublicKey;
    private final SecureRandom random = new SecureRandom();

    public CentralStatusClient(String endpoint, String serviceKeyId, byte[] servicePublicKey) {
        if (endpoint == null || !endpoint.startsWith("https://")
                || endpoint.length() > 512 || serviceKeyId == null
                || !serviceKeyId.matches("[A-Z0-9][A-Z0-9._-]{0,63}")
                || servicePublicKey == null || servicePublicKey.length == 0
                || servicePublicKey.length > 512) {
            throw new IllegalArgumentException("Central verification configuration is incomplete");
        }
        this.endpoint = endpoint;
        this.serviceKeyId = serviceKeyId;
        this.servicePublicKey = servicePublicKey.clone();
    }

    public Result check(String issuerId, SignedDocumentEnvelope envelope) throws Exception {
        if (issuerId == null || issuerId.isEmpty() || envelope == null) {
            throw new IllegalArgumentException("Issuer and signed document are required");
        }
        String nonce = newNonce();
        String envelopeHash = sha256UrlSafe(envelope.toWireValue());
        JSONObject request = new JSONObject();
        request.put("issuerId", issuerId);
        request.put("documentId", envelope.getDocumentId());
        request.put("envelopeHash", envelopeHash);
        request.put("nonce", nonce);

        HttpURLConnection connection = null;
        try {
            URL url = new URL(endpoint);
            connection = (HttpURLConnection) url.openConnection();
            connection.setRequestMethod("POST");
            connection.setConnectTimeout(10000);
            connection.setReadTimeout(12000);
            connection.setInstanceFollowRedirects(false);
            connection.setDoOutput(true);
            connection.setRequestProperty("Content-Type", "application/json; charset=utf-8");
            connection.setRequestProperty("Accept", "application/json");
            byte[] body = request.toString().getBytes(StandardCharsets.UTF_8);
            connection.setFixedLengthStreamingMode(body.length);
            try (OutputStream output = connection.getOutputStream()) {
                output.write(body);
            }
            int code = connection.getResponseCode();
            if (code != 200) throw new IllegalStateException("Status service HTTP " + code);
            byte[] responseBytes;
            try (InputStream input = connection.getInputStream()) {
                responseBytes = readBounded(input);
            }
            JSONObject response = new JSONObject(new String(responseBytes, StandardCharsets.UTF_8));
            JSONObject payload = response.getJSONObject("payload");
            String status = payload.getString("status");
            String responseIssuer = payload.getString("issuerId");
            String documentId = payload.getString("documentId");
            String hash = payload.getString("envelopeHash");
            String checkedAt = payload.getString("checkedAt");
            String responseNonce = payload.getString("nonce");
            String responseKeyId = response.getString("serviceKeyId");
            String algorithm = response.getString("signatureAlgorithm");
            byte[] signature = Base64.decode(response.getString("signature"),
                    Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);

            boolean valid = StatusResponseVerifier.verify(status, responseIssuer, documentId,
                    hash, checkedAt, responseNonce, responseKeyId, algorithm, signature,
                    servicePublicKey, serviceKeyId, nonce, issuerId,
                    envelope.getDocumentId(), envelopeHash);
            if (!valid) throw new SecurityException("Central status response signature or request binding is invalid");
            return new Result(status, checkedAt);
        } finally {
            if (connection != null) connection.disconnect();
        }
    }

    private String newNonce() {
        byte[] bytes = new byte[24];
        random.nextBytes(bytes);
        return Base64.encodeToString(bytes, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
    }

    private static String sha256UrlSafe(String value) throws Exception {
        byte[] digest = MessageDigest.getInstance("SHA-256")
                .digest(value.getBytes(StandardCharsets.US_ASCII));
        return Base64.encodeToString(digest, Base64.URL_SAFE | Base64.NO_WRAP | Base64.NO_PADDING);
    }

    private static byte[] readBounded(InputStream input) throws Exception {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        byte[] buffer = new byte[2048];
        int total = 0;
        int count;
        while ((count = input.read(buffer)) != -1) {
            total += count;
            if (total > MAX_RESPONSE_BYTES) throw new IllegalStateException("Status response is too large");
            output.write(buffer, 0, count);
        }
        return output.toByteArray();
    }

    public static final class Result {
        private final String status;
        private final String checkedAt;
        Result(String status, String checkedAt) {
            this.status = status;
            this.checkedAt = checkedAt;
        }
        public String getStatus() { return status; }
        public String getCheckedAt() { return checkedAt; }
    }
}
