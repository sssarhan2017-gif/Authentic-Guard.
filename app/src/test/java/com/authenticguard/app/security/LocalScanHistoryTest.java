package com.authenticguard.app.security;

import android.content.SharedPreferences;

import org.junit.Test;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;

import static org.junit.Assert.*;

public class LocalScanHistoryTest {
    @Test
    public void firstRecordIsSavedAndSecondRecordIsReportedAsRepeat() {
        LocalScanHistory history = new LocalScanHistory(new MemoryPreferences());

        LocalScanHistory.ScanRecord first = history.record("ORG_A", "KEY_1", "DOC_100");
        LocalScanHistory.ScanRecord second = history.record("ORG_A", "KEY_1", "DOC_100");

        assertTrue(first.isSaved());
        assertEquals(0, first.getPreviousCount());
        assertTrue(second.isSaved());
        assertEquals(1, second.getPreviousCount());
        assertTrue(second.getLastSeen() >= first.getFirstSeen());
    }

    @Test
    public void sameDocumentUnderDifferentIssuersHasSeparateHistory() {
        LocalScanHistory history = new LocalScanHistory(new MemoryPreferences());

        history.record("ORG_A", "KEY_1", "DOC_100");
        LocalScanHistory.ScanRecord otherIssuer = history.record("ORG_B", "KEY_1", "DOC_100");

        assertTrue(otherIssuer.isSaved());
        assertEquals(0, otherIssuer.getPreviousCount());
    }

    @Test
    public void rotatedKeyForSameIssuerIsDetectedAsRepeat() {
        LocalScanHistory history = new LocalScanHistory(new MemoryPreferences());

        LocalScanHistory.ScanRecord first = history.record("ORG_A", "KEY_OLD", "DOC_100");
        LocalScanHistory.ScanRecord afterRotation = history.record("ORG_A", "KEY_NEW", "DOC_100");

        assertEquals(0, first.getPreviousCount());
        assertEquals(1, afterRotation.getPreviousCount());
    }

    @Test
    public void keyRotationForSameIssuerStillDetectsRepeat() {
        LocalScanHistory history = new LocalScanHistory(new MemoryPreferences());

        LocalScanHistory.ScanRecord first = history.record("ORG_A", "KEY_OLD", "DOC_100");
        LocalScanHistory.ScanRecord afterRotation = history.record("ORG_A", "KEY_NEW", "DOC_100");

        assertEquals(0, first.getPreviousCount());
        assertEquals(1, afterRotation.getPreviousCount());
    }

    @Test
    public void emptyIdentifiersAreRejectedWithoutWriting() {
        MemoryPreferences preferences = new MemoryPreferences();
        LocalScanHistory history = new LocalScanHistory(preferences);

        LocalScanHistory.ScanRecord emptyIssuer = history.record("", "KEY_1", "DOC_100");
        LocalScanHistory.ScanRecord emptyDocument = history.record("ORG_A", "KEY_1", "");

        assertFalse(emptyIssuer.isSaved());
        assertFalse(emptyDocument.isSaved());
        assertTrue(preferences.getAll().isEmpty());
    }

    private static final class MemoryPreferences implements SharedPreferences {
        private final Map<String, Object> values = new HashMap<>();

        @Override public Map<String, ?> getAll() { return new HashMap<>(values); }
        @Override public String getString(String key, String defValue) {
            Object value = values.get(key); return value instanceof String ? (String) value : defValue;
        }
        @Override public Set<String> getStringSet(String key, Set<String> defValues) {
            Object value = values.get(key); return value instanceof Set ? (Set<String>) value : defValues;
        }
        @Override public int getInt(String key, int defValue) {
            Object value = values.get(key); return value instanceof Integer ? (Integer) value : defValue;
        }
        @Override public long getLong(String key, long defValue) {
            Object value = values.get(key); return value instanceof Long ? (Long) value : defValue;
        }
        @Override public float getFloat(String key, float defValue) {
            Object value = values.get(key); return value instanceof Float ? (Float) value : defValue;
        }
        @Override public boolean getBoolean(String key, boolean defValue) {
            Object value = values.get(key); return value instanceof Boolean ? (Boolean) value : defValue;
        }
        @Override public boolean contains(String key) { return values.containsKey(key); }
        @Override public Editor edit() { return new MemoryEditor(); }
        @Override public void registerOnSharedPreferenceChangeListener(OnSharedPreferenceChangeListener listener) { }
        @Override public void unregisterOnSharedPreferenceChangeListener(OnSharedPreferenceChangeListener listener) { }

        private final class MemoryEditor implements Editor {
            private final Map<String, Object> pending = new HashMap<>();
            private boolean clear;
            @Override public Editor putString(String key, String value) { pending.put(key, value); return this; }
            @Override public Editor putStringSet(String key, Set<String> values) { pending.put(key, values); return this; }
            @Override public Editor putInt(String key, int value) { pending.put(key, value); return this; }
            @Override public Editor putLong(String key, long value) { pending.put(key, value); return this; }
            @Override public Editor putFloat(String key, float value) { pending.put(key, value); return this; }
            @Override public Editor putBoolean(String key, boolean value) { pending.put(key, value); return this; }
            @Override public Editor remove(String key) { pending.put(key, this); return this; }
            @Override public Editor clear() { clear = true; return this; }
            @Override public boolean commit() { applyChanges(); return true; }
            @Override public void apply() { applyChanges(); }
            private void applyChanges() {
                if (clear) values.clear();
                for (Map.Entry<String, Object> entry : pending.entrySet()) {
                    if (entry.getValue() == this) values.remove(entry.getKey());
                    else values.put(entry.getKey(), entry.getValue());
                }
            }
        }
    }
}
