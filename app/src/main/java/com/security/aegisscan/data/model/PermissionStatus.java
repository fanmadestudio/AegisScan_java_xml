package com.security.aegisscan.data.model;

import androidx.annotation.NonNull;

/**
 * Status satu izin sensitif yang dideklarasikan aplikasi (aktif/diizinkan vs belum aktif).
 */
public class PermissionStatus {

    @NonNull
    private final String permission;
    @NonNull
    private final String label;
    @NonNull
    private final String description;
    private final boolean granted;
    private final boolean critical;

    public PermissionStatus(
            @NonNull String permission,
            @NonNull String label,
            @NonNull String description,
            boolean granted,
            boolean critical
    ) {
        this.permission = permission;
        this.label = label;
        this.description = description;
        this.granted = granted;
        this.critical = critical;
    }

    @NonNull
    public String getPermission() {
        return permission;
    }

    @NonNull
    public String getLabel() {
        return label;
    }

    @NonNull
    public String getDescription() {
        return description;
    }

    public boolean isGranted() {
        return granted;
    }

    public boolean isCritical() {
        return critical;
    }

    @NonNull
    public String getShortCode() {
        int dot = permission.lastIndexOf('.');
        return dot >= 0 ? permission.substring(dot + 1) : permission;
    }
}
