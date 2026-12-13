package com.security.aegisscan.data.local;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.security.aegisscan.data.model.ScannedApp;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Cache in-memory thread-safe untuk menyimpan hasil pindaian aplikasi (beserta Drawable icon)
 * sehingga AppDetailActivity dapat mengambil data secara aman hanya lewat packageName.
 */
public final class ScanCacheRepository {

    private static final ScanCacheRepository INSTANCE = new ScanCacheRepository();

    private final Map<String, ScannedApp> appMap = new LinkedHashMap<>();

    private ScanCacheRepository() {
    }

    @NonNull
    public static ScanCacheRepository getInstance() {
        return INSTANCE;
    }

    public synchronized void replaceAll(@NonNull List<ScannedApp> apps) {
        appMap.clear();
        for (ScannedApp app : apps) {
            appMap.put(app.getPackageName(), app);
        }
    }

    @NonNull
    public synchronized List<ScannedApp> getAll() {
        return Collections.unmodifiableList(new ArrayList<>(appMap.values()));
    }

    @Nullable
    public synchronized ScannedApp findByPackageName(@Nullable String packageName) {
        if (packageName == null) {
            return null;
        }
        return appMap.get(packageName);
    }

    public synchronized void updateSha256(@NonNull String packageName, @NonNull String sha256) {
        ScannedApp app = appMap.get(packageName);
        if (app != null) {
            app.setSha256Hash(sha256);
        }
    }

    public synchronized void updateWhitelistState(@NonNull String packageName, boolean whitelisted) {
        ScannedApp app = appMap.get(packageName);
        if (app != null) {
            app.setWhitelisted(whitelisted);
        }
    }

    public synchronized void syncWhitelist(@NonNull Set<String> whitelistedPackages) {
        for (ScannedApp app : appMap.values()) {
            app.setWhitelisted(whitelistedPackages.contains(app.getPackageName()));
        }
    }
}
