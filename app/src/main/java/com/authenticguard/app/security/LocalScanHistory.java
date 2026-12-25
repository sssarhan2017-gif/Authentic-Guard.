package com.authenticguard.app.security;

import android.content.Context;
import android.content.SharedPreferences;

/**
 * Persistent, device-local scan history.
 *
 * This records repeated scans on this installation only. It is not a shared
 * consumption registry and must never be presented as proof that a document
 * has not been used elsewhere.
 */
public final class LocalScanHistory {
    private static final String PREFS = "authentic_guard_scan_history";
    private static final String PREFIX = "document.";
    private final SharedPreferences preferences;

    public LocalScanHistory(Context context) {
        if (context == null) throw new IllegalArgumentException("Context is required");
        preferences = context.getApplicationContext()
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    public synchronized ScanRecord record(String documentId) {
        if (documentId == null || documentId.isEmpty()) {
            return new ScanRecord(0, false);
        }
        String key = PREFIX + documentId;
        long previous = preferences.getLong(key + ".count", 0L);
        long now = System.currentTimeMillis();
        SharedPreferences.Editor editor = preferences.edit()
                .putLong(key + ".count", previous + 1L)
                .putLong(key + ".last_seen", now);
        if (previous == 0L) editor.putLong(key + ".first_seen", now);
        boolean saved = editor.commit();
        return new ScanRecord(previous, saved);
    }

    public long getScanCount(String documentId) {
        if (documentId == null || documentId.isEmpty()) return 0L;
        return preferences.getLong(PREFIX + documentId + ".count", 0L);
    }

    public static final class ScanRecord {
        private final long previousCount;
        private final boolean saved;

        private ScanRecord(long previousCount, boolean saved) {
            this.previousCount = previousCount;
            this.saved = saved;
        }

        public long getPreviousCount() { return previousCount; }
        public boolean isSaved() { return saved; }
    }
}
