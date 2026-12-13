package com.security.aegisscan.data.model;

import android.graphics.drawable.Drawable;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.security.aegisscan.data.scanner.PermissionCatalog;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Model POJO hasil analisis satu aplikasi terpasang (v1.2.0).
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
    @NonNull
    private final InstallSourceType installSourceType;
    private final boolean hiddenApp;
    private final boolean accessibilityActive;
    private final boolean deviceAdminActive;
    @NonNull
    private final List<PermissionStatus> permissionStatuses;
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
    private boolean whitelisted;

    public ScannedApp(
            @NonNull String appName,
            @NonNull String packageName,
            @NonNull String versionName,
            @Nullable Drawable icon,
            @Nullable String installerPackage,
            @NonNull String installerName,
            @NonNull InstallSourceType installSourceType,
            boolean hiddenApp,
            boolean accessibilityActive,
            boolean deviceAdminActive,
            @NonNull List<PermissionStatus> permissionStatuses,
            @NonNull RiskLevel riskLevel,
            @NonNull List<String> riskReasons,
            @NonNull String apkPath,
            @Nullable String sha256Hash,
            boolean whitelisted
    ) {
        this.appName = appName;
        this.packageName = packageName;
        this.versionName = versionName;
        this.icon = icon;
        this.installerPackage = installerPackage;
        this.installerName = installerName;
        this.installSourceType = installSourceType;
        this.hiddenApp = hiddenApp;
        this.accessibilityActive = accessibilityActive;
        this.deviceAdminActive = deviceAdminActive;
        this.permissionStatuses = Collections.unmodifiableList(new ArrayList<>(permissionStatuses));

        List<String> permNames = new ArrayList<>(permissionStatuses.size());
        for (PermissionStatus status : permissionStatuses) {
            permNames.add(status.getPermission());
        }
        this.dangerousPermissions = Collections.unmodifiableList(permNames);

        this.riskLevel = riskLevel;
        this.riskReasons = Collections.unmodifiableList(new ArrayList<>(riskReasons));
        this.apkPath = apkPath;
        this.sha256Hash = sha256Hash;
        this.whitelisted = whitelisted;
    }

    /**
     * Konstruktor kompatibilitas untuk pembuatan dummy/test ringkas.
     */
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
        this(
                appName,
                packageName,
                versionName,
                icon,
                installerPackage,
                installerName,
                isSideloaded ? InstallSourceType.SIDELOADED : InstallSourceType.PLAY_STORE,
                false,
                false,
                false,
                toDefaultStatuses(dangerousPermissions),
                riskLevel,
                riskReasons,
                apkPath,
                sha256Hash,
                false
        );
    }

    @NonNull
    private static List<PermissionStatus> toDefaultStatuses(@NonNull List<String> permissions) {
        List<PermissionStatus> list = new ArrayList<>(permissions.size());
        for (String perm : permissions) {
            PermissionCatalog.Info info = PermissionCatalog.infoOf(perm);
            list.add(new PermissionStatus(
                    info.getPermission(),
                    info.getLabel(),
                    info.getDescription(),
                    true,
                    info.isCritical()
            ));
        }
        return list;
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

    @NonNull
    public InstallSourceType getInstallSourceType() {
        return installSourceType;
    }

    public boolean isSideloaded() {
        return installSourceType == InstallSourceType.SIDELOADED;
    }

    public boolean isOemVerified() {
        return installSourceType == InstallSourceType.OEM_VERIFIED;
    }

    public boolean isHiddenApp() {
        return hiddenApp;
    }

    public boolean isAccessibilityActive() {
        return accessibilityActive;
    }

    public boolean isDeviceAdminActive() {
        return deviceAdminActive;
    }

    @NonNull
    public List<PermissionStatus> getPermissionStatuses() {
        return permissionStatuses;
    }

    @NonNull
    public List<String> getDangerousPermissions() {
        return dangerousPermissions;
    }

    public int getGrantedPermissionCount() {
        int count = 0;
        for (PermissionStatus status : permissionStatuses) {
            if (status.isGranted()) {
                count++;
            }
        }
        return count;
    }

    public boolean hasAccessibilityPermission() {
        if (accessibilityActive) {
            return true;
        }
        for (PermissionStatus status : permissionStatuses) {
            if (PermissionCatalog.BIND_ACCESSIBILITY_SERVICE.equals(status.getPermission())) {
                return true;
            }
        }
        return false;
    }

    @NonNull
    public RiskLevel getRiskLevel() {
        return riskLevel;
    }

    @NonNull
    public RiskLevel getEffectiveRiskLevel() {
        return whitelisted ? RiskLevel.LOW : riskLevel;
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

    public boolean isWhitelisted() {
        return whitelisted;
    }

    public void setWhitelisted(boolean whitelisted) {
        this.whitelisted = whitelisted;
    }
}
