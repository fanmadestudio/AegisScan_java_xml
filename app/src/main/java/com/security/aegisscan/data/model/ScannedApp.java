package com.security.aegisscan.data.model;

import android.graphics.drawable.Drawable;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Model POJO hasil analisis satu aplikasi terpasang.
 * Disimpan melalui ScanCacheRepository agar aman diakses lintas Activity termasuk Drawable icon.
 */
public class ScannedApp {

    @NonNull
    private final String appName;
    @NonNull
    private final String packageName;
    @NonNull
    private final String versionName;
    @Nullable
    private final Drawable icon;
    @Nullable
    private final String installerPackage;
    @NonNull
    private final String installerName;
    private final boolean isSideloaded;
    @NonNull
    private final List<String> dangerousPermissions;
    @NonNull
    private final RiskLevel riskLevel;
    @NonNull
    private final List<String> riskReasons;
    @NonNull
    private final String apkPath;
    @Nullable
    private String sha256Hash;

    public ScannedApp(
            @NonNull String appName,
            @NonNull String packageName,
            @NonNull String versionName,
            @Nullable Drawable icon,
            @Nullable String installerPackage,
            @NonNull String installerName,
            boolean isSideloaded,
            @NonNull List<String> dangerousPermissions,
            @NonNull RiskLevel riskLevel,
            @NonNull List<String> riskReasons,
            @NonNull String apkPath,
            @Nullable String sha256Hash
    ) {
        this.appName = appName;
        this.packageName = packageName;
        this.versionName = versionName;
        this.icon = icon;
        this.installerPackage = installerPackage;
        this.installerName = installerName;
        this.isSideloaded = isSideloaded;
        this.dangerousPermissions = Collections.unmodifiableList(new ArrayList<>(dangerousPermissions));
        this.riskLevel = riskLevel;
        this.riskReasons = Collections.unmodifiableList(new ArrayList<>(riskReasons));
        this.apkPath = apkPath;
        this.sha256Hash = sha256Hash;
    }

    @NonNull
    public String getAppName() {
        return appName;
    }

    @NonNull
    public String getPackageName() {
        return packageName;
    }

    @NonNull
    public String getVersionName() {
        return versionName;
    }

    @Nullable
    public Drawable getIcon() {
        return icon;
    }

    @Nullable
    public String getInstallerPackage() {
        return installerPackage;
    }

    @NonNull
    public String getInstallerName() {
        return installerName;
    }

    public boolean isSideloaded() {
        return isSideloaded;
    }

    @NonNull
    public List<String> getDangerousPermissions() {
        return dangerousPermissions;
    }

    @NonNull
    public RiskLevel getRiskLevel() {
        return riskLevel;
    }

    @NonNull
    public List<String> getRiskReasons() {
        return riskReasons;
    }

    @NonNull
    public String getApkPath() {
        return apkPath;
    }

    @Nullable
    public String getSha256Hash() {
        return sha256Hash;
    }

    public void setSha256Hash(@Nullable String sha256Hash) {
        this.sha256Hash = sha256Hash;
    }
}
