package com.security.aegisscan.data.local;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.content.pm.SigningInfo;
import android.os.Build;
import android.util.Log;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.core.content.pm.PackageInfoCompat;

import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.security.aegisscan.data.model.AppHashInventory;
import com.security.aegisscan.data.scanner.AppScannerEngine;

import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStreamWriter;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Repositori inventaris hash backend lokal tersembunyi (tidak ditampilkan di UI).
 * Mengindeks seluruh aplikasi (user + sistem) untuk menghitung apk_sha256 dan signing_cert_sha256
 * secara inkremental, lalu menyimpannya secara atomik ke filesDir/backend/app_hash_inventory.json.
 */
public final class AppHashInventoryRepository {

    private static final String TAG = "AegisScan.Inventory";
    private static final String BACKEND_DIR = "backend";
    private static final String INVENTORY_FILE = "app_hash_inventory.json";
    private static final String INVENTORY_TMP_FILE = "app_hash_inventory.json.tmp";

    private static volatile AppHashInventoryRepository instance;

    private final Context appContext;
    private final PackageManager packageManager;
    private final Gson gson;
    private final ExecutorService executorService;
    private final AtomicBoolean isIndexing = new AtomicBoolean(false);
    private final Object fileLock = new Object();
    private final Map<String, AppHashInventory.Entry> memoryCache = new HashMap<>();
    private volatile boolean cacheLoaded = false;

    private AppHashInventoryRepository(@NonNull Context context) {
        this.appContext = context.getApplicationContext();
        this.packageManager = this.appContext.getPackageManager();
        this.gson = new GsonBuilder().setPrettyPrinting().create();
        this.executorService = Executors.newSingleThreadExecutor();
    }

    @NonNull
    public static AppHashInventoryRepository getInstance(@NonNull Context context) {
        if (instance == null) {
            synchronized (AppHashInventoryRepository.class) {
                if (instance == null) {
                    instance = new AppHashInventoryRepository(context);
                }
            }
        }
        return instance;
    }

    /**
     * Memicu sinkronisasi inventaris hash di background thread secara non-blocking.
     */
    public void triggerBackgroundSync() {
        if (!isIndexing.compareAndSet(false, true)) {
            return;
        }
        executorService.execute(new Runnable() {
            @Override
            public void run() {
                try {
                    syncInventoryInternal();
                } catch (Exception e) {
                    Log.w(TAG, "Gagal menyinkronkan inventaris hash lokal: " + e.getMessage());
                } finally {
                    isIndexing.set(false);
                }
            }
        });
    }

    /**
     * Cache sharing: mengambil apk_sha256 yang sudah terindeks agar AppDetailActivity
     * tidak perlu menghitung ulang hash file APK yang belum berubah.
     */
    @Nullable
    public String findApkSha256(@NonNull String packageName, @Nullable String expectedApkPath) {
        ensureCacheLoaded();
        AppHashInventory.Entry entry;
        synchronized (fileLock) {
            entry = memoryCache.get(packageName);
        }
        if (entry == null) {
            return null;
        }
        String sha256 = entry.getApkSha256();
        if (sha256 == null || sha256.isEmpty()) {
            return null;
        }
        if (expectedApkPath != null && !expectedApkPath.isEmpty()
                && !expectedApkPath.equals(entry.getApkPath())) {
            return null;
        }
        return sha256;
    }

    private void ensureCacheLoaded() {
        if (cacheLoaded) {
            return;
        }
        synchronized (fileLock) {
            if (cacheLoaded) {
                return;
            }
            AppHashInventory loaded = readInventoryLocked();
            if (loaded != null) {
                for (AppHashInventory.Entry entry : loaded.getApps()) {
                    if (entry != null && entry.getPackageName() != null) {
                        memoryCache.put(entry.getPackageName(), entry);
                    }
                }
            }
            cacheLoaded = true;
        }
    }

    private void syncInventoryInternal() {
        long start = System.currentTimeMillis();
        ensureCacheLoaded();

        Map<String, AppHashInventory.Entry> existingSnapshot;
        synchronized (fileLock) {
            existingSnapshot = new HashMap<>(memoryCache);
        }

        List<PackageInfo> packages = getAllPackagesWithSigningCompat();
        List<AppHashInventory.Entry> updatedEntries = new ArrayList<>(packages.size());
        Map<String, AppHashInventory.Entry> nextCache = new HashMap<>(packages.size());

        int reusedCount = 0;
        int computedCount = 0;

        for (PackageInfo pkg : packages) {
            ApplicationInfo appInfo = pkg.applicationInfo;
            if (appInfo == null || appInfo.sourceDir == null) {
                continue;
            }
            String pkgName = pkg.packageName;
            String apkPath = appInfo.sourceDir;
            File apkFile = new File(apkPath);
            long apkSize = apkFile.isFile() ? apkFile.length() : -1L;
            long versionCode = PackageInfoCompat.getLongVersionCode(pkg);
            long lastUpdateTime = pkg.lastUpdateTime;

            AppHashInventory.Entry cached = existingSnapshot.get(pkgName);
            if (cached != null
                    && cached.matchesMetadata(versionCode, lastUpdateTime, apkPath, apkSize)
                    && cached.getSigningCertSha256() != null
                    && !cached.getSigningCertSha256().isEmpty()) {
                updatedEntries.add(cached);
                nextCache.put(pkgName, cached);
                reusedCount++;
                continue;
            }

            String apkSha256 = null;
            try {
                apkSha256 = AppScannerEngine.calculateSha256(apkPath);
            } catch (IOException ignored) {
            }

            String certSha256 = extractSigningCertSha256(pkg);
            String appName = loadAppLabel(appInfo, pkgName);
            String versionName = pkg.versionName != null ? pkg.versionName : "-";
            boolean isSystem = (appInfo.flags & ApplicationInfo.FLAG_SYSTEM) != 0
                    || (appInfo.flags & ApplicationInfo.FLAG_UPDATED_SYSTEM_APP) != 0;

            AppHashInventory.Entry entry = new AppHashInventory.Entry(
                    pkgName,
                    appName,
                    isSystem,
                    versionCode,
                    versionName,
                    lastUpdateTime,
                    apkPath,
                    apkSize,
                    apkSha256,
                    certSha256,
                    System.currentTimeMillis()
            );
            updatedEntries.add(entry);
            nextCache.put(pkgName, entry);
            computedCount++;
        }

        AppHashInventory inventory = new AppHashInventory(System.currentTimeMillis(), updatedEntries);
        synchronized (fileLock) {
            writeInventoryAtomicallyLocked(inventory);
            memoryCache.clear();
            memoryCache.putAll(nextCache);
            cacheLoaded = true;
        }

        long elapsed = System.currentTimeMillis() - start;
        Log.d(TAG, "Inventaris hash lokal selesai (" + elapsed + " ms) | total="
                + updatedEntries.size() + ", cacheHit=" + reusedCount + ", computed=" + computedCount);
    }

    @NonNull
    @SuppressWarnings("deprecation")
    private List<PackageInfo> getAllPackagesWithSigningCompat() {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                return packageManager.getInstalledPackages(
                        PackageManager.PackageInfoFlags.of(PackageManager.GET_SIGNING_CERTIFICATES)
                );
            } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                return packageManager.getInstalledPackages(PackageManager.GET_SIGNING_CERTIFICATES);
            } else {
                return packageManager.getInstalledPackages(PackageManager.GET_SIGNATURES);
            }
        } catch (Exception e) {
            return Collections.emptyList();
        }
    }

    @Nullable
    @SuppressWarnings("deprecation")
    private String extractSigningCertSha256(@NonNull PackageInfo pkg) {
        try {
            Signature[] signatures = null;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                SigningInfo signingInfo = pkg.signingInfo;
                if (signingInfo != null) {
                    signatures = signingInfo.hasMultipleSigners()
                            ? signingInfo.getApkContentsSigners()
                            : signingInfo.getSigningCertificateHistory();
                }
            } else {
                signatures = pkg.signatures;
            }
            if (signatures != null && signatures.length > 0 && signatures[0] != null) {
                return AppScannerEngine.sha256OfBytes(signatures[0].toByteArray());
            }
        } catch (Exception ignored) {
        }
        return null;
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

    @NonNull
    private File getBackendDir() {
        return new File(appContext.getFilesDir(), BACKEND_DIR);
    }

    @NonNull
    private File getInventoryFile() {
        return new File(getBackendDir(), INVENTORY_FILE);
    }

    @Nullable
    private AppHashInventory readInventoryLocked() {
        File file = getInventoryFile();
        if (!file.exists() || !file.isFile()) {
            return null;
        }
        try (InputStreamReader reader = new InputStreamReader(
                new FileInputStream(file), StandardCharsets.UTF_8)) {
            return gson.fromJson(reader, AppHashInventory.class);
        } catch (Exception e) {
            return null;
        }
    }

    private void writeInventoryAtomicallyLocked(@NonNull AppHashInventory inventory) {
        File dir = getBackendDir();
        if (!dir.exists() && !dir.mkdirs()) {
            return;
        }
        File tmpFile = new File(dir, INVENTORY_TMP_FILE);
        File targetFile = new File(dir, INVENTORY_FILE);

        try (OutputStreamWriter writer = new OutputStreamWriter(
                new FileOutputStream(tmpFile), StandardCharsets.UTF_8)) {
            gson.toJson(inventory, writer);
            writer.flush();
        } catch (IOException e) {
            tmpFile.delete();
            return;
        }

        if (!tmpFile.renameTo(targetFile)) {
            if (targetFile.exists() && targetFile.delete()) {
                if (!tmpFile.renameTo(targetFile)) {
                    tmpFile.delete();
                }
            } else {
                tmpFile.delete();
            }
        }
    }
}
