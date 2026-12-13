package com.security.aegisscan.data.scanner;

import android.app.KeyguardManager;
import android.app.admin.DevicePolicyManager;
import android.content.ContentResolver;
import android.content.Context;
import android.os.Build;
import android.provider.Settings;
import android.util.Log;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.security.aegisscan.data.model.DeviceSecurityAudit;
import com.security.aegisscan.data.model.InstallSourceType;
import com.security.aegisscan.data.model.ScannedApp;

import java.util.List;

/**
 * Auditor 6 indikator keamanan perangkat Android secara lokal (offline)
 * dengan pencatatan terstruktur ke Logcat tag AegisScan.Audit.
 */
public class DeviceSecurityAuditor {

    public static final String TAG = "AegisScan.Audit";

    private final Context appContext;

    public DeviceSecurityAuditor(@NonNull Context context) {
        this.appContext = context.getApplicationContext();
    }

    @NonNull
    public DeviceSecurityAudit runAudit(@Nullable List<ScannedApp> scannedApps) {
        boolean deviceSecure = isDeviceSecure();
        boolean adbEnabled = isAdbEnabled();
        boolean devOptionsEnabled = isDeveloperOptionsEnabled();
        boolean storageEncrypted = isStorageEncrypted();
        String securityPatch = Build.VERSION.SECURITY_PATCH;

        int nonOemOfficialElevated = 0;
        int nonOemSideloadedElevated = 0;

        if (scannedApps != null) {
            for (ScannedApp app : scannedApps) {
                if (app.isOemVerified()) {
                    continue;
                }
                if (app.isAccessibilityActive() || app.isDeviceAdminActive()) {
                    if (app.getInstallSourceType() == InstallSourceType.SIDELOADED) {
                        nonOemSideloadedElevated++;
                    } else {
                        nonOemOfficialElevated++;
                    }
                }
            }
        }

        DeviceSecurityEvaluator.Snapshot snapshot = new DeviceSecurityEvaluator.Snapshot(
                deviceSecure,
                adbEnabled,
                devOptionsEnabled,
                storageEncrypted,
                securityPatch,
                System.currentTimeMillis(),
                nonOemOfficialElevated,
                nonOemSideloadedElevated
        );

        DeviceSecurityAudit audit = DeviceSecurityEvaluator.evaluate(snapshot);
        Log.i(TAG, "Audit perangkat selesai: " + audit.getSummaryText()
                + " | lock=" + deviceSecure
                + ", adb=" + adbEnabled
                + ", devOpt=" + devOptionsEnabled
                + ", enc=" + storageEncrypted
                + ", patch=" + securityPatch
                + ", elevatedOfficial=" + nonOemOfficialElevated
                + ", elevatedSideload=" + nonOemSideloadedElevated);
        return audit;
    }

    private boolean isDeviceSecure() {
        try {
            KeyguardManager km = (KeyguardManager) appContext.getSystemService(Context.KEYGUARD_SERVICE);
            return km != null && km.isDeviceSecure();
        } catch (Exception e) {
            return false;
        }
    }

    private boolean isAdbEnabled() {
        try {
            ContentResolver cr = appContext.getContentResolver();
            return Settings.Global.getInt(cr, Settings.Global.ADB_ENABLED, 0) == 1;
        } catch (Exception e) {
            return false;
        }
    }

    private boolean isDeveloperOptionsEnabled() {
        try {
            ContentResolver cr = appContext.getContentResolver();
            return Settings.Global.getInt(cr, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0) == 1;
        } catch (Exception e) {
            return false;
        }
    }

    private boolean isStorageEncrypted() {
        try {
            DevicePolicyManager dpm =
                    (DevicePolicyManager) appContext.getSystemService(Context.DEVICE_POLICY_SERVICE);
            if (dpm == null) {
                return false;
            }
            int status = dpm.getStorageEncryptionStatus();
            return status == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE
                    || status == DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_PER_USER;
        } catch (Exception e) {
            return false;
        }
    }
}
