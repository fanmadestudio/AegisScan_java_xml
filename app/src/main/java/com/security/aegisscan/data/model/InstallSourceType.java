package com.security.aegisscan.data.model;

import androidx.annotation.NonNull;

/**
 * Klasifikasi sumber instalasi aplikasi pada perangkat Android.
 */
public enum InstallSourceType {
    PLAY_STORE("Play Store"),
    TRUSTED_STORE("Toko Resmi"),
    OEM_VERIFIED("OEM Verified"),
    SIDELOADED("Sideloaded");

    private final String label;

    InstallSourceType(@NonNull String label) {
        this.label = label;
    }

    @NonNull
    public String getLabel() {
        return label;
    }

    public boolean isOfficialStore() {
        return this == PLAY_STORE || this == TRUSTED_STORE;
    }
}
