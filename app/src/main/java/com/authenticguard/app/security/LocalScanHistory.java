package com.authenticguard.app.security;

import android.content.Context;
import android.content.SharedPreferences;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Map;

/**
 * Persistent device-local inspection history.
 * It deliberately does not claim global duplicate detection or revocation.
 */
public final class LocalScanHistory {
    private static final String PREFS = "authentic_guard_scan_history_v1";
    private static final String PREFIX = "record_";
    private static final int MAX_RECORDS = 500;
    private final SharedPreferences preferences;

    public LocalScanHistory(Context context) {
        this(requirePreferences(context));
    }

    /** Package-private injection point for deterministic storage tests. */
    LocalScanHistory(SharedPreferences preferences) {
        if (preferences == null) throw new IllegalArgumentException("Preferences are required");
        this.preferences = preferences;
    }

    private static SharedPreferences requirePreferences(Context context) {
        if (context == null) throw new IllegalArgumentException("Context is required");
        Context applicationContext = context.getApplicationContext();
        if (applicationContext == null) applicationContext = context;
        return applicationContext.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    /** Records a verified envelope by stable issuer identity, independent of key rotation. */
    public synchronized ScanRecord record(String issuerId, String issuerKeyId, String documentId) {
        if (issuerId == null || issuerId.isEmpty()
                || issuerKeyId == null || issuerKeyId.isEmpty()
                || documentId == null || documentId.isEmpty()) {
            return new ScanRecord(false, 0L, 0L, 0);
        }
        final String key;
        try {
            key = PREFIX + sha256(issuerId + "|" + documentId);
        } catch (NoSuchAlgorithmException exception) {
            return new ScanRecord(false, 0L, 0L, 0);
        }

        long now = System.currentTimeMillis();
        long previousCount = preferences.getLong(key + "_count", 0L);
        long firstSeen = preferences.getLong(key + "_first", now);
        long newCount = previousCount == Long.MAX_VALUE ? Long.MAX_VALUE : previousCount + 1L;
        boolean saved = preferences.edit()
                .putLong(key + "_count", newCount)
                .putLong(key + "_first", firstSeen)
                .putLong(key + "_last", now)
                .commit();

        if (saved) pruneOldRecords(key);
        int safePrevious = previousCount > Integer.MAX_VALUE
                ? Integer.MAX_VALUE : (int) previousCount;
        return new ScanRecord(saved, firstSeen, now, safePrevious);
    }

    private void pruneOldRecords(String currentKey) {
        Map<String, ?> all = preferences.getAll();
        List<RecordKey> records = new ArrayList<>();
        for (String key : all.keySet()) {
            if (key.startsWith(PREFIX) && key.endsWith("_count")) {
                String base = key.substring(0, key.length() - "_count".length());
                records.add(new RecordKey(base, preferences.getLong(base + "_last", 0L)));
            }
        }
        if (records.size() <= MAX_RECORDS) return;
        Collections.sort(records, new Comparator<RecordKey>() {
            @Override
            public int compare(RecordKey left, RecordKey right) {
                return left.lastSeen < right.lastSeen ? -1
                        : (left.lastSeen == right.lastSeen ? 0 : 1);
            }
        });
        SharedPreferences.Editor editor = preferences.edit();
        int remove = records.size() - MAX_RECORDS;
        for (RecordKey item : records) {
            if (remove <= 0) break;
            if (!item.key.equals(currentKey)) {
                editor.remove(item.key + "_count");
                editor.remove(item.key + "_first");
                editor.remove(item.key + "_last");
                remove--;
            }
        }
        editor.apply();
    }

    private static String sha256(String value) throws NoSuchAlgorithmException {
        byte[] digest = MessageDigest.getInstance("SHA-256")
                .digest(value.getBytes(StandardCharsets.UTF_8));
        StringBuilder hex = new StringBuilder(digest.length * 2);
        for (byte item : digest) {
            hex.append(String.format(java.util.Locale.ROOT, "%02x", item & 0xff));
        }
        return hex.toString();
    }

    private static final class RecordKey {
        final String key;
        final long lastSeen;
        RecordKey(String key, long lastSeen) {
            this.key = key;
            this.lastSeen = lastSeen;
        }
    }

    public static final class ScanRecord {
        private final boolean saved;
        private final long firstSeen;
        private final long lastSeen;
        private final int previousCount;
        ScanRecord(boolean saved, long firstSeen, long lastSeen, int previousCount) {
            this.saved = saved;
            this.firstSeen = firstSeen;
            this.lastSeen = lastSeen;
            this.previousCount = previousCount;
        }
        public boolean isSaved() { return saved; }
        public long getFirstSeen() { return firstSeen; }
        public long getLastSeen() { return lastSeen; }
        public int getPreviousCount() { return previousCount; }
    }
}
