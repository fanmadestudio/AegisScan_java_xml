package com.security.aegisscan.data.local;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/**
 * Penyimpanan lokal berbasis SharedPreferences untuk VirusTotal API Key dan daftar Whitelist manual.
 */
public class SettingsManager {

    private static final String PREF_NAME = "aegisscan_settings";
    private static final String KEY_VIRUSTOTAL_API_KEY = "virustotal_api_key";
    private static final String KEY_WHITELISTED_PACKAGES = "whitelisted_packages";

    private final SharedPreferences preferences;

    public SettingsManager(@NonNull Context context) {
        this.preferences = context.getApplicationContext()
                .getSharedPreferences(PREF_NAME, Context.MODE_PRIVATE);
    }

    public void saveApiKey(@NonNull String apiKey) {
        preferences.edit()
                .putString(KEY_VIRUSTOTAL_API_KEY, apiKey.trim())
                .apply();
    }

    @NonNull
    public String getApiKey() {
        String value = preferences.getString(KEY_VIRUSTOTAL_API_KEY, "");
        return value != null ? value.trim() : "";
    }

    public boolean hasApiKey() {
        return !getApiKey().isEmpty();
    }

    @NonNull
    public Set<String> getWhitelistedPackages() {
        Set<String> stored = preferences.getStringSet(KEY_WHITELISTED_PACKAGES, null);
        if (stored == null || stored.isEmpty()) {
            return Collections.emptySet();
        }
        return Collections.unmodifiableSet(new HashSet<>(stored));
    }

    public boolean isWhitelisted(@Nullable String packageName) {
        if (packageName == null || packageName.trim().isEmpty()) {
            return false;
        }
        Set<String> stored = preferences.getStringSet(KEY_WHITELISTED_PACKAGES, null);
        return stored != null && stored.contains(packageName.trim());
    }

    public void addWhitelistedPackage(@NonNull String packageName) {
        String trimmed = packageName.trim();
        if (trimmed.isEmpty()) {
            return;
        }
        Set<String> updated = new HashSet<>(getWhitelistedPackages());
        updated.add(trimmed);
        preferences.edit()
                .putStringSet(KEY_WHITELISTED_PACKAGES, updated)
                .apply();
    }

    public void removeWhitelistedPackage(@NonNull String packageName) {
        String trimmed = packageName.trim();
        if (trimmed.isEmpty()) {
            return;
        }
        Set<String> updated = new HashSet<>(getWhitelistedPackages());
        if (updated.remove(trimmed)) {
            preferences.edit()
                    .putStringSet(KEY_WHITELISTED_PACKAGES, updated)
                    .apply();
        }
    }

    public boolean toggleWhitelist(@NonNull String packageName) {
        if (isWhitelisted(packageName)) {
            removeWhitelistedPackage(packageName);
            return false;
        } else {
            addWhitelistedPackage(packageName);
            return true;
        }
    }

    public void clearWhitelist() {
        preferences.edit()
                .remove(KEY_WHITELISTED_PACKAGES)
                .apply();
    }
}
