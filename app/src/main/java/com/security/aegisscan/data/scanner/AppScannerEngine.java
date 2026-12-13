package com.security.aegisscan.data.scanner;

import android.accessibilityservice.AccessibilityServiceInfo;
import android.app.admin.DevicePolicyManager;
import android.content.ComponentName;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ActivityInfo;
import android.content.pm.ApplicationInfo;
import android.content.pm.InstallSourceInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.content.pm.ServiceInfo;
import android.graphics.drawable.Drawable;
import android.os.Build;
import android.util.Log;
import android.view.accessibility.AccessibilityManager;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.security.aegisscan.data.model.InstallSourceType;
import com.security.aegisscan.data.model.PermissionStatus;
import com.security.aegisscan.data.model.RiskLevel;
import com.security.aegisscan.data.model.ScannedApp;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Mesin pemindai aplikasi terpasang v1.2.0 dan utilitas SHA-256 streaming.
 * Harus dipanggil dari background thread agar tidak memblokir UI.
 */
public class AppScannerEngine {

    public static final String TAG = "AegisScan.Scanner";
    public static final String OWN_PACKAGE = "com.security.aegisscan";
    public static final String PLAY_STORE_PACKAGE = "com.android.vending";

    private static final Map<String, String> TRUSTED_STORE_NAMES;
    private static final Map<String, String> OEM_INSTALLER_NAMES;

    static {
        Map<String, String> stores = new HashMap<>();
        stores.put("com.sec.android.app.samsungapps", "Samsung Galaxy Store");
        stores.put("com.xiaomi.mipicks", "Xiaomi GetApps");
        stores.put("com.xiaomi.discover", "Xiaomi GetApps");
        stores.put("com.huawei.appmarket", "Huawei AppGallery");
        stores.put("com.heytap.market", "OPPO/OnePlus App Market");
        stores.put("com.oppo.market", "OPPO App Market");
        stores.put("com.bbk.appstore", "vivo V-Appstore");
        stores.put("com.vivo.appstore", "vivo V-Appstore");
        stores.put("com.amazon.venezia", "Amazon Appstore");
        stores.put("org.fdroid.fdroid", "F-Droid");
        stores.put("org.fdroid.fdroid.privileged", "F-Droid Privileged");
        TRUSTED_STORE_NAMES = Collections.unmodifiableMap(stores);

        Map<String, String> oem = new HashMap<>();
        oem.put("com.samsung.android.preloadinstaller", "Samsung Preload Installer");
        oem.put("com.sec.android.preloadinstaller", "Samsung Preload Installer");
        oem.put("com.sec.android.easyMover", "Samsung Smart Switch");
        oem.put("com.sec.android.easyMover.Agent", "Samsung Smart Switch");
        oem.put("com.samsung.android.scloud", "Samsung Cloud");
        oem.put("com.samsung.android.app.omcagent", "Samsung OMC Agent");
        oem.put("com.samsung.android.app.omcagent.service", "Samsung OMC Agent");
        oem.put("com.wssyncmldm", "Samsung Software Update");
        oem.put("com.sec.android.soagent", "Samsung Software Update");
        oem.put("com.google.android.apps.restore", "Google Restore");
        oem.put("com.android.managedprovisioning", "Android Provisioning");
        OEM_INSTALLER_NAMES = Collections.unmodifiableMap(oem);
    }

    public interface ScanProgressListener {
        void onProgress(int scanned, int total, @NonNull String currentAppName);
    }

    public static final class RiskResult {
        public final RiskLevel riskLevel;
        public final List<String> reasons;

        public RiskResult(RiskLevel riskLevel, List<String> reasons) {
            this.riskLevel = riskLevel;
            this.reasons = reasons;
        }
    }

    private final Context appContext;
    private final PackageManager packageManager;

    public AppScannerEngine(@NonNull Context context) {
        this.appContext = context.getApplicationContext();
        this.packageManager = this.appContext.getPackageManager();
    }

    /**
     * Memindai seluruh aplikasi pengguna (non-sistem dan bukan updated system app).
     */
    @NonNull
    public List<ScannedApp> scanInstalledUserApps(
            @Nullable ScanProgressListener listener,
            @NonNull Set<String> whitelistedPackages
    ) {
        long startTime = System.currentTimeMillis();
        List<PackageInfo> allPackages = getInstalledPackagesCompat();
        List<PackageInfo> userPackages = new ArrayList<>();

        for (PackageInfo pkg : allPackages) {
            ApplicationInfo appInfo = pkg.applicationInfo;
            if (appInfo == null) {
                continue;
            }
            boolean isSystem = (appInfo.flags & ApplicationInfo.FLAG_SYSTEM) != 0
                    || (appInfo.flags & ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0;
            if (!isSystem && !OWN_PACKAGE.equals(pkg.packageName)) {
                userPackages.add(pkg);
            }
        }

        Set<String> oemReferencePackages = collectSystemReferencePackages();
        Set<String> activeAccessibilityPackages = queryActiveAccessibilityPackages();
        Set<String> activeDeviceAdminPackages = queryActiveDeviceAdminPackages();

        int total = userPackages.size();
        List<ScannedApp> results = new ArrayList<>(total);

        int highCount = 0;
        int mediumCount = 0;
        int lowCount = 0;
        int sideloadedCount = 0;
        int hiddenCount = 0;

        for (int i = 0; i < total; i++) {
            PackageInfo pkg = userPackages.get(i);
            ScannedApp analyzed = analyzePackage(
                    pkg,
                    oemReferencePackages,
                    activeAccessibilityPackages,
                    activeDeviceAdminPackages,
                    whitelistedPackages.contains(pkg.packageName)
            );
            if (analyzed != null) {
                results.add(analyzed);
                if (analyzed.getRiskLevel() == RiskLevel.HIGH) {
                    highCount++;
                } else if (analyzed.getRiskLevel() == RiskLevel.MEDIUM) {
                    mediumCount++;
                } else {
                    lowCount++;
                }
                if (analyzed.isSideloaded()) {
                    sideloadedCount++;
                }
                if (analyzed.isHiddenApp()) {
                    hiddenCount++;
                }
            }
            if (listener != null) {
                String currentName = analyzed != null ? analyzed.getAppName() : pkg.packageName;
                listener.onProgress(i + 1, total, currentName);
            }
        }

        sortScannedApps(results);

        long durationMs = System.currentTimeMillis() - startTime;
        Log.i(TAG, "Scan selesai dalam " + durationMs + " ms | totalPaket=" + allPackages.size()
                + ", aplikasiPengguna=" + results.size()
                + ", HIGH=" + highCount
                + ", MEDIUM=" + mediumCount
                + ", LOW=" + lowCount
                + ", sideloaded=" + sideloadedCount
                + ", hidden=" + hiddenCount);

        return results;
    }

    @NonNull
    public List<ScannedApp> scanInstalledUserApps(@Nullable ScanProgressListener listener) {
        return scanInstalledUserApps(listener, Collections.<String>emptySet());
    }

    public static void sortScannedApps(@NonNull List<ScannedApp> list) {
        Collections.sort(list, new Comparator<ScannedApp>() {
            @Override
            public int compare(ScannedApp a, ScannedApp b) {
                int riskCompare = Integer.compare(
                        a.getEffectiveRiskLevel().ordinal(),
                        b.getEffectiveRiskLevel().ordinal()
                );
                if (riskCompare != 0) {
                    return riskCompare;
                }
                if (a.isWhitelisted() != b.isWhitelisted()) {
                    return a.isWhitelisted() ? 1 : -1;
                }
                return a.getAppName().toLowerCase(Locale.getDefault())
                        .compareTo(b.getAppName().toLowerCase(Locale.getDefault()));
            }
        });
    }

    @Nullable
    private ScannedApp analyzePackage(
            @NonNull PackageInfo pkg,
            @NonNull Set<String> oemReferencePackages,
            @NonNull Set<String> activeAccessibilityPackages,
            @NonNull Set<String> activeDeviceAdminPackages,
            boolean isWhitelisted
    ) {
        ApplicationInfo appInfo = pkg.applicationInfo;
        if (appInfo == null) {
            return null;
        }

        String packageName = pkg.packageName;
        String appName = loadAppLabel(appInfo, packageName);
        Drawable icon = loadAppIcon(appInfo);
        String versionName = pkg.versionName != null ? pkg.versionName : "-";
        String apkPath = appInfo.sourceDir != null ? appInfo.sourceDir : "-";

        String installerPackage = resolveInstallerPackage(packageName);
        boolean matchesOemSignature = matchesSystemOrOemSignature(packageName, oemReferencePackages);
        InstallSourceType sourceType = classifyInstallSource(installerPackage, matchesOemSignature);
        String installerName = resolveInstallerName(installerPackage, sourceType, matchesOemSignature);

        boolean accessibilityActive = activeAccessibilityPackages.contains(packageName);
        boolean deviceAdminActive = activeDeviceAdminPackages.contains(packageName);
        boolean isHiddenApp = (sourceType != InstallSourceType.OEM_VERIFIED)
                && (packageManager.getLaunchIntentForPackage(packageName) == null);

        List<PermissionStatus> permissionStatuses = detectPermissionStatuses(
                pkg, accessibilityActive, deviceAdminActive
        );

        RiskScoringPolicy.Result riskResult = RiskScoringPolicy.evaluate(
                sourceType,
                installerName,
                permissionStatuses,
                accessibilityActive,
                deviceAdminActive,
                isHiddenApp
        );

        return new ScannedApp(
                appName,
                packageName,
                versionName,
                icon,
                installerPackage,
                installerName,
                sourceType,
                isHiddenApp,
                accessibilityActive,
                deviceAdminActive,
                permissionStatuses,
                riskResult.riskLevel,
                riskResult.reasons,
                apkPath,
                null,
                isWhitelisted
        );
    }

    @NonNull
    public static InstallSourceType classifyInstallSource(
            @Nullable String installerPackage,
            boolean matchesOemSignature
    ) {
        if (matchesOemSignature) {
            return InstallSourceType.OEM_VERIFIED;
        }
        if (installerPackage != null) {
            if (PLAY_STORE_PACKAGE.equals(installerPackage)) {
                return InstallSourceType.PLAY_STORE;
            }
            if (TRUSTED_STORE_NAMES.containsKey(installerPackage)) {
                return InstallSourceType.TRUSTED_STORE;
            }
            if (OEM_INSTALLER_NAMES.containsKey(installerPackage)) {
                return InstallSourceType.OEM_VERIFIED;
            }
        }
        return InstallSourceType.SIDELOADED;
    }

    @NonNull
    private Set<String> collectSystemReferencePackages() {
        Set<String> refs = new HashSet<>();
        refs.add("android");

        // Tambahkan toko sistem dan launcher sistem yang memiliki FLAG_SYSTEM
        List<String> candidates = new ArrayList<>(TRUSTED_STORE_NAMES.keySet());
        candidates.addAll(OEM_INSTALLER_NAMES.keySet());
        candidates.add(PLAY_STORE_PACKAGE);

        for (String pkgName : candidates) {
            if (isSystemPackageInstalled(pkgName)) {
                refs.add(pkgName);
            }
        }

        try {
            Intent homeIntent = new Intent(Intent.ACTION_MAIN);
            homeIntent.addCategory(Intent.CATEGORY_HOME);
            List<ResolveInfo> homes = queryIntentActivitiesCompat(homeIntent);
            for (ResolveInfo info : homes) {
                if (info.activityInfo != null && info.activityInfo.packageName != null) {
                    String homePkg = info.activityInfo.packageName;
                    if (isSystemPackageInstalled(homePkg)) {
                        refs.add(homePkg);
                    }
                }
            }
        } catch (Exception ignored) {
        }

        return refs;
    }

    private boolean isSystemPackageInstalled(@NonNull String packageName) {
        try {
            ApplicationInfo info = packageManager.getApplicationInfo(packageName, 0);
            return (info.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
        } catch (Exception e) {
            return false;
        }
    }

    private boolean matchesSystemOrOemSignature(
            @NonNull String packageName,
            @NonNull Set<String> referencePackages
    ) {
        for (String ref : referencePackages) {
            try {
                if (packageManager.checkSignatures(packageName, ref) == PackageManager.SIGNATURE_MATCH) {
                    return true;
                }
            } catch (Exception ignored) {
            }
        }
        return false;
    }

    @NonNull
    private Set<String> queryActiveAccessibilityPackages() {
        Set<String> active = new HashSet<>();
        try {
            AccessibilityManager am = (AccessibilityManager)
                    appContext.getSystemService(Context.ACCESSIBILITY_SERVICE);
            if (am == null) {
                return active;
            }
            List<AccessibilityServiceInfo> services =
                    am.getEnabledAccessibilityServiceList(AccessibilityServiceInfo.FEEDBACK_ALL_MASK);
            if (services != null) {
                for (AccessibilityServiceInfo info : services) {
                    if (info != null && info.getResolveInfo() != null
                            && info.getResolveInfo().serviceInfo != null
                            && info.getResolveInfo().serviceInfo.packageName != null) {
                        active.add(info.getResolveInfo().serviceInfo.packageName);
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return active;
    }

    @NonNull
    private Set<String> queryActiveDeviceAdminPackages() {
        Set<String> active = new HashSet<>();
        try {
            DevicePolicyManager dpm = (DevicePolicyManager)
                    appContext.getSystemService(Context.DEVICE_POLICY_SERVICE);
            if (dpm == null) {
                return active;
            }
            List<ComponentName> admins = dpm.getActiveAdmins();
            if (admins != null) {
                for (ComponentName admin : admins) {
                    if (admin != null && admin.getPackageName() != null) {
                        active.add(admin.getPackageName());
                    }
                }
            }
        } catch (Exception ignored) {
        }
        return active;
    }

    @NonNull
    @SuppressWarnings("deprecation")
    private List<ResolveInfo> queryIntentActivitiesCompat(@NonNull Intent intent) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            return packageManager.queryIntentActivities(
                    intent, PackageManager.ResolveInfoFlags.of(0)
            );
        }
        return packageManager.queryIntentActivities(intent, 0);
    }

    @NonNull
    @SuppressWarnings("deprecation")
    private List<PackageInfo> getInstalledPackagesCompat() {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                return packageManager.getInstalledPackages(
                        PackageManager.PackageInfoFlags.of(PackageManager.GET_PERMISSIONS)
                );
            } else {
                return packageManager.getInstalledPackages(PackageManager.GET_PERMISSIONS);
            }
        } catch (Exception e) {
            return Collections.emptyList();
        }
    }

    @Nullable
    @SuppressWarnings("deprecation")
    private PackageInfo getComponentsInfo(@NonNull String packageName) {
        try {
            int flags = PackageManager.GET_SERVICES | PackageManager.GET_RECEIVERS;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                return packageManager.getPackageInfo(
                        packageName,
                        PackageManager.PackageInfoFlags.of(flags)
                );
            } else {
                return packageManager.getPackageInfo(packageName, flags);
            }
        } catch (Exception e) {
            return null;
        }
    }

    @Nullable
    @SuppressWarnings("deprecation")
    private String resolveInstallerPackage(@NonNull String packageName) {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                InstallSourceInfo sourceInfo = packageManager.getInstallSourceInfo(packageName);
                String installing = sourceInfo.getInstallingPackageName();
                return installing != null ? installing : sourceInfo.getInitiatingPackageName();
            } else {
                return packageManager.getInstallerPackageName(packageName);
            }
        } catch (Exception e) {
            return null;
        }
    }

    @NonNull
    private String resolveInstallerName(
            @Nullable String installerPackage,
            @NonNull InstallSourceType sourceType,
            boolean matchesOemSignature
    ) {
        if (installerPackage != null) {
            if (PLAY_STORE_PACKAGE.equals(installerPackage)) {
                return "Google Play Store";
            }
            String trustedName = TRUSTED_STORE_NAMES.get(installerPackage);
            if (trustedName != null) {
                return trustedName;
            }
            String oemName = OEM_INSTALLER_NAMES.get(installerPackage);
            if (oemName != null) {
                return oemName;
            }
            if ("com.android.packageinstaller".equals(installerPackage)
                    || "com.google.android.packageinstaller".equals(installerPackage)
                    || "com.samsung.android.packageinstaller".equals(installerPackage)) {
                return matchesOemSignature
                        ? "Terverifikasi Sertifikat OEM"
                        : "Package Installer (APK manual)";
            }
            try {
                ApplicationInfo info = packageManager.getApplicationInfo(installerPackage, 0);
                CharSequence label = packageManager.getApplicationLabel(info);
                if (label != null && label.length() > 0) {
                    return label.toString();
                }
            } catch (Exception ignored) {
            }
            return installerPackage;
        }
        if (sourceType == InstallSourceType.OEM_VERIFIED || matchesOemSignature) {
            return "Terverifikasi Sertifikat OEM / Sistem";
        }
        return "Tidak diketahui (instalasi manual / ADB)";
    }

    @NonNull
    private String loadAppLabel(@NonNull ApplicationInfo appInfo, @NonNull String fallback) {
        try {
            CharSequence label = packageManager.getApplicationLabel(appInfo);
            return label != null && label.length() > 0 ? label.toString() : fallback;
        } catch (Exception e) {
            return fallback;
        }
    }

    @Nullable
    private Drawable loadAppIcon(@NonNull ApplicationInfo appInfo) {
        try {
            return packageManager.getApplicationIcon(appInfo);
        } catch (Exception e) {
            return null;
        }
    }

    @NonNull
    private List<PermissionStatus> detectPermissionStatuses(
            @NonNull PackageInfo pkg,
            boolean accessibilityActive,
            boolean deviceAdminActive
    ) {
        Map<String, Boolean> grantedMap = new LinkedHashMap<>();

        if (pkg.requestedPermissions != null) {
            int[] flags = pkg.requestedPermissionsFlags;
            for (int i = 0; i < pkg.requestedPermissions.length; i++) {
                String perm = pkg.requestedPermissions[i];
                if (!PermissionCatalog.isMonitored(perm)) {
                    continue;
                }
                boolean granted = false;
                if (PermissionCatalog.BIND_ACCESSIBILITY_SERVICE.equals(perm)) {
                    granted = accessibilityActive;
                } else if (PermissionCatalog.BIND_DEVICE_ADMIN.equals(perm)) {
                    granted = deviceAdminActive;
                } else {
                    boolean flagGranted = flags != null && i < flags.length
                            && (flags[i] & PackageInfo.REQUESTED_PERMISSION_GRANTED) != 0;
                    boolean pmGranted = packageManager.checkPermission(perm, pkg.packageName)
                            == PackageManager.PERMISSION_GRANTED;
                    granted = flagGranted || pmGranted;
                }
                grantedMap.put(perm, granted);
            }
        }

        // BIND_ACCESSIBILITY_SERVICE dan BIND_DEVICE_ADMIN dideklarasikan pada service/receiver.
        PackageInfo components = getComponentsInfo(pkg.packageName);
        if (components != null) {
            if (components.services != null) {
                for (ServiceInfo service : components.services) {
                    if (service != null && PermissionCatalog.isComponentPermission(service.permission)) {
                        boolean live = PermissionCatalog.BIND_ACCESSIBILITY_SERVICE.equals(service.permission)
                                ? accessibilityActive
                                : deviceAdminActive;
                        grantedMap.put(service.permission, live);
                    }
                }
            }
            if (components.receivers != null) {
                for (ActivityInfo receiver : components.receivers) {
                    if (receiver != null && PermissionCatalog.isComponentPermission(receiver.permission)) {
                        boolean live = PermissionCatalog.BIND_DEVICE_ADMIN.equals(receiver.permission)
                                ? deviceAdminActive
                                : accessibilityActive;
                        grantedMap.put(receiver.permission, live);
                    }
                }
            }
        }

        if (accessibilityActive) {
            grantedMap.put(PermissionCatalog.BIND_ACCESSIBILITY_SERVICE, true);
        }
        if (deviceAdminActive) {
            grantedMap.put(PermissionCatalog.BIND_DEVICE_ADMIN, true);
        }

        List<PermissionStatus> statuses = new ArrayList<>(grantedMap.size());
        for (Map.Entry<String, Boolean> entry : grantedMap.entrySet()) {
            PermissionCatalog.Info info = PermissionCatalog.infoOf(entry.getKey());
            statuses.add(new PermissionStatus(
                    info.getPermission(),
                    info.getLabel(),
                    info.getDescription(),
                    Boolean.TRUE.equals(entry.getValue()),
                    info.isCritical()
            ));
        }

        Collections.sort(statuses, new Comparator<PermissionStatus>() {
            @Override
            public int compare(PermissionStatus a, PermissionStatus b) {
                if (a.isGranted() != b.isGranted()) {
                    return a.isGranted() ? -1 : 1;
                }
                return Integer.compare(
                        PermissionCatalog.orderOf(a.getPermission()),
                        PermissionCatalog.orderOf(b.getPermission())
                );
            }
        });
        return statuses;
    }

    /**
     * Helper delegasi ke RiskScoringPolicy untuk kompatibilitas panggilan sederhana.
     */
    @NonNull
    public static RiskResult evaluateRisk(
            boolean isSideloaded,
            @NonNull String installerName,
            @NonNull List<String> permissions
    ) {
        List<PermissionStatus> statuses = new ArrayList<>(permissions.size());
        for (String perm : permissions) {
            PermissionCatalog.Info info = PermissionCatalog.infoOf(perm);
            statuses.add(new PermissionStatus(
                    info.getPermission(),
                    info.getLabel(),
                    info.getDescription(),
                    true,
                    info.isCritical()
            ));
        }
        RiskScoringPolicy.Result res = RiskScoringPolicy.evaluate(
                isSideloaded ? InstallSourceType.SIDELOADED : InstallSourceType.PLAY_STORE,
                installerName,
                statuses,
                false,
                false,
                false
        );
        return new RiskResult(res.riskLevel, res.reasons);
    }

    /**
     * Menghitung SHA-256 file APK secara streaming (buffer 8 KB) agar hemat RAM.
     */
    @NonNull
    public static String calculateSha256(@NonNull String apkFilePath) throws IOException {
        File file = new File(apkFilePath);
        if (!file.exists() || !file.isFile()) {
            throw new IOException("File APK tidak ditemukan: " + apkFilePath);
        }

        MessageDigest digest;
        try {
            digest = MessageDigest.getInstance("SHA-256");
        } catch (NoSuchAlgorithmException e) {
            throw new IOException("Algoritma SHA-256 tidak tersedia", e);
        }

        byte[] buffer = new byte[8192];
        try (InputStream input = new FileInputStream(file)) {
            int bytesRead;
            while ((bytesRead = input.read(buffer)) != -1) {
                digest.update(buffer, 0, bytesRead);
            }
        }

        return bytesToHex(digest.digest());
    }

    @NonNull
    public static String sha256OfBytes(@NonNull byte[] data) throws NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        return bytesToHex(digest.digest(data));
    }

    @NonNull
    private static String bytesToHex(@NonNull byte[] hashBytes) {
        StringBuilder hex = new StringBuilder(hashBytes.length * 2);
        for (byte b : hashBytes) {
            hex.append(String.format(Locale.US, "%02x", b));
        }
        return hex.toString();
    }
}
