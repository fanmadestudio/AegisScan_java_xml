package com.security.aegisscan.data.scanner;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.InstallSourceInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.content.pm.ActivityInfo;
import android.graphics.drawable.Drawable;
import android.os.Build;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.security.aegisscan.data.model.RiskLevel;
import com.security.aegisscan.data.model.ScannedApp;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;

/**
 * Mesin pemindai aplikasi terpasang dan utilitas SHA-256 streaming.
 * Harus dipanggil dari background thread agar tidak memblokir UI.
 */
public class AppScannerEngine {

    public static final String OWN_PACKAGE = "com.security.aegisscan";
    public static final String PLAY_STORE_PACKAGE = "com.android.vending";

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

    private final PackageManager packageManager;

    public AppScannerEngine(@NonNull Context context) {
        this.packageManager = context.getApplicationContext().getPackageManager();
    }

    /**
     * Memindai seluruh aplikasi pengguna (non-sistem) yang terpasang pada perangkat.
     */
    @NonNull
    public List<ScannedApp> scanInstalledUserApps(@Nullable ScanProgressListener listener) {
        List<PackageInfo> allPackages = getInstalledPackagesCompat();
        List<PackageInfo> userPackages = new ArrayList<>();

        for (PackageInfo pkg : allPackages) {
            ApplicationInfo appInfo = pkg.applicationInfo;
            if (appInfo == null) {
                continue;
            }
            boolean isUserApp = (appInfo.flags & ApplicationInfo.FLAG_SYSTEM) == 0;
            if (isUserApp && !OWN_PACKAGE.equals(pkg.packageName)) {
                userPackages.add(pkg);
            }
        }

        int total = userPackages.size();
        List<ScannedApp> results = new ArrayList<>(total);

        for (int i = 0; i < total; i++) {
            PackageInfo pkg = userPackages.get(i);
            ScannedApp analyzed = analyzePackage(pkg);
            if (analyzed != null) {
                results.add(analyzed);
            }
            if (listener != null) {
                String currentName = analyzed != null ? analyzed.getAppName() : pkg.packageName;
                listener.onProgress(i + 1, total, currentName);
            }
        }

        Collections.sort(results, new Comparator<ScannedApp>() {
            @Override
            public int compare(ScannedApp a, ScannedApp b) {
                int riskCompare = Integer.compare(a.getRiskLevel().ordinal(), b.getRiskLevel().ordinal());
                if (riskCompare != 0) {
                    return riskCompare;
                }
                return a.getAppName().toLowerCase(Locale.getDefault())
                        .compareTo(b.getAppName().toLowerCase(Locale.getDefault()));
            }
        });

        return results;
    }

    @Nullable
    private ScannedApp analyzePackage(@NonNull PackageInfo pkg) {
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
        boolean isSideloaded = !PLAY_STORE_PACKAGE.equals(installerPackage);
        String installerName = resolveInstallerName(installerPackage);

        List<String> dangerousPermissions = detectDangerousPermissions(pkg);
        RiskResult riskResult = evaluateRisk(isSideloaded, installerName, dangerousPermissions);

        return new ScannedApp(
                appName,
                packageName,
                versionName,
                icon,
                installerPackage,
                installerName,
                isSideloaded,
                dangerousPermissions,
                riskResult.riskLevel,
                riskResult.reasons,
                apkPath,
                null
        );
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
    private String resolveInstallerName(@Nullable String installerPackage) {
        if (installerPackage == null || installerPackage.isEmpty()) {
            return "Tidak diketahui (instalasi manual / ADB)";
        }
        if (PLAY_STORE_PACKAGE.equals(installerPackage)) {
            return "Google Play Store";
        }
        if ("com.android.packageinstaller".equals(installerPackage)
                || "com.google.android.packageinstaller".equals(installerPackage)
                || "com.samsung.android.packageinstaller".equals(installerPackage)) {
            return "Package Installer (APK manual)";
        }
        try {
            ApplicationInfo info = packageManager.getApplicationInfo(installerPackage, 0);
            CharSequence label = packageManager.getApplicationLabel(info);
            return label != null ? label.toString() : installerPackage;
        } catch (Exception e) {
            return installerPackage;
        }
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
    private List<String> detectDangerousPermissions(@NonNull PackageInfo pkg) {
        Set<String> found = new LinkedHashSet<>();

        if (pkg.requestedPermissions != null) {
            for (String perm : pkg.requestedPermissions) {
                if (PermissionCatalog.isMonitored(perm)) {
                    found.add(perm);
                }
            }
        }

        // BIND_ACCESSIBILITY_SERVICE dan BIND_DEVICE_ADMIN dideklarasikan pada service/receiver.
        PackageInfo components = getComponentsInfo(pkg.packageName);
        if (components != null) {
            if (components.services != null) {
                for (ServiceInfo service : components.services) {
                    if (service != null && PermissionCatalog.isComponentPermission(service.permission)) {
                        found.add(service.permission);
                    }
                }
            }
            if (components.receivers != null) {
                for (ActivityInfo receiver : components.receivers) {
                    if (receiver != null && PermissionCatalog.isComponentPermission(receiver.permission)) {
                        found.add(receiver.permission);
                    }
                }
            }
        }

        List<String> sorted = new ArrayList<>(found);
        Collections.sort(sorted, new Comparator<String>() {
            @Override
            public int compare(String a, String b) {
                return Integer.compare(PermissionCatalog.orderOf(a), PermissionCatalog.orderOf(b));
            }
        });
        return sorted;
    }

    /**
     * Algoritma penilaian risiko murni sesuai spesifikasi:
     * - HIGH: Sideloaded dengan >= 1 izin kritis, ATAU Play Store dengan >= 3 izin kritis.
     * - MEDIUM: Sideloaded tanpa izin kritis, ATAU Play Store dengan 1-2 izin kritis atau >= 3 izin sensitif biasa.
     * - LOW: Play Store dengan izin wajar.
     */
    @NonNull
    public static RiskResult evaluateRisk(
            boolean isSideloaded,
            @NonNull String installerName,
            @NonNull List<String> permissions
    ) {
        List<String> critical = new ArrayList<>();
        List<String> regular = new ArrayList<>();
        for (String perm : permissions) {
            if (PermissionCatalog.isCritical(perm)) {
                critical.add(perm);
            } else if (PermissionCatalog.isRegular(perm)) {
                regular.add(perm);
            }
        }

        List<String> reasons = new ArrayList<>();
        RiskLevel level;

        if (isSideloaded && !critical.isEmpty()) {
            reasons.add("Aplikasi ini dipasang dari luar Google Play Store (sumber: " + installerName
                    + "). Aplikasi dari sumber tidak resmi tidak melewati pemeriksaan Google Play Protect.");
            reasons.add("Aplikasi meminta " + critical.size() + " izin kritis: "
                    + joinPermissionLabels(critical)
                    + ". Kombinasi sumber tidak resmi dan izin kritis adalah pola umum pada malware.");
            level = RiskLevel.HIGH;
        } else if (!isSideloaded && critical.size() >= 3) {
            reasons.add("Meskipun berasal dari Google Play Store, aplikasi ini meminta "
                    + critical.size() + " izin kritis sekaligus: " + joinPermissionLabels(critical)
                    + ". Jumlah izin kritis sebanyak ini tidak wajar untuk kebanyakan aplikasi.");
            level = RiskLevel.HIGH;
        } else if (isSideloaded) {
            reasons.add("Aplikasi ini dipasang dari luar Google Play Store (sumber: " + installerName
                    + "), sehingga keasliannya tidak dapat dipastikan. Belum ditemukan izin kritis.");
            if (!regular.isEmpty()) {
                reasons.add("Aplikasi juga meminta izin sensitif: " + joinPermissionLabels(regular) + ".");
            }
            level = RiskLevel.MEDIUM;
        } else if (!critical.isEmpty()) {
            reasons.add("Aplikasi dari Google Play Store ini meminta " + critical.size()
                    + " izin kritis: " + joinPermissionLabels(critical)
                    + ". Pastikan izin tersebut memang sesuai dengan fungsi aplikasi.");
            if (!regular.isEmpty()) {
                reasons.add("Aplikasi juga meminta izin sensitif lain: " + joinPermissionLabels(regular) + ".");
            }
            level = RiskLevel.MEDIUM;
        } else if (regular.size() >= 3) {
            reasons.add("Aplikasi dari Google Play Store ini meminta " + regular.size()
                    + " izin sensitif sekaligus: " + joinPermissionLabels(regular)
                    + ". Periksa apakah semua izin tersebut memang dibutuhkan.");
            level = RiskLevel.MEDIUM;
        } else {
            reasons.add("Aplikasi dipasang dari Google Play Store dan hanya meminta izin yang wajar.");
            level = RiskLevel.LOW;
        }

        return new RiskResult(level, reasons);
    }

    @NonNull
    private static String joinPermissionLabels(@NonNull List<String> permissions) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < permissions.size(); i++) {
            if (i > 0) {
                sb.append(", ");
            }
            sb.append(PermissionCatalog.labelOf(permissions.get(i)));
        }
        return sb.toString();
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

        byte[] hashBytes = digest.digest();
        StringBuilder hex = new StringBuilder(hashBytes.length * 2);
        for (byte b : hashBytes) {
            hex.append(String.format(Locale.US, "%02x", b));
        }
        return hex.toString();
    }
}
