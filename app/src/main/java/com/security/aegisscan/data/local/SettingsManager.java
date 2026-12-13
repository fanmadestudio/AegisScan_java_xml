package com.security.aegisscan.data.local;

import android.content.Context;
import android.content.SharedPreferences;

import androidx.annotation.NonNull;

/**
 * Penyimpanan lokal berbasis SharedPreferences untuk VirusTotal API Key.
 */
public class SettingsManager {

    private static final String PREF_NAME = "aegisscan_settings";
    private static final String KEY_VIRUSTOTAL_API_KEY = "virustotal_api_key";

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
}
