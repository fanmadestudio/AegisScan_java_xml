package com.security.aegisscan.data.model;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.google.gson.annotations.SerializedName;

import java.util.ArrayList;
import java.util.List;

/**
 * Model JSON untuk inventaris hash APK & sertifikat tanda tangan lokal (backend tersembunyi).
 */
public class AppHashInventory {

    public static final int CURRENT_SCHEMA_VERSION = 1;

    @SerializedName("schema_version")
    private int schemaVersion = CURRENT_SCHEMA_VERSION;

    @SerializedName("updated_at_ms")
    private long updatedAtMs;

    @SerializedName("total_apps")
    private int totalApps;

    @SerializedName("apps")
    @NonNull
    private List<Entry> apps = new ArrayList<>();

    public AppHashInventory() {
    }

    public AppHashInventory(long updatedAtMs, @NonNull List<Entry> apps) {
        this.schemaVersion = CURRENT_SCHEMA_VERSION;
        this.updatedAtMs = updatedAtMs;
        this.apps = new ArrayList<>(apps);
        this.totalApps = this.apps.size();
    }

    public int getSchemaVersion() {
        return schemaVersion;
    }

    public long getUpdatedAtMs() {
        return updatedAtMs;
    }

    public int getTotalApps() {
        return totalApps;
    }

    @NonNull
    public List<Entry> getApps() {
        return apps;
    }

    public static class Entry {
        @SerializedName("package_name")
        @Nullable
        private String packageName;

        @SerializedName("app_name")
        @Nullable
        private String appName;

        @SerializedName("is_system_app")
        private boolean systemApp;

        @SerializedName("version_code")
        private long versionCode;

        @SerializedName("version_name")
        @Nullable
        private String versionName;

        @SerializedName("last_update_time_ms")
        private long lastUpdateTimeMs;

        @SerializedName("apk_path")
        @Nullable
        private String apkPath;

        @SerializedName("apk_size_bytes")
        private long apkSizeBytes;

        @SerializedName("apk_sha256")
        @Nullable
        private String apkSha256;

        @SerializedName("signing_cert_sha256")
        @Nullable
        private String signingCertSha256;

        @SerializedName("indexed_at_ms")
        private long indexedAtMs;

        public Entry() {
        }

        public Entry(
                @NonNull String packageName,
                @NonNull String appName,
                boolean systemApp,
                long versionCode,
                @NonNull String versionName,
                long lastUpdateTimeMs,
                @NonNull String apkPath,
                long apkSizeBytes,
                @Nullable String apkSha256,
                @Nullable String signingCertSha256,
                long indexedAtMs
        ) {
            this.packageName = packageName;
            this.appName = appName;
            this.systemApp = systemApp;
            this.versionCode = versionCode;
            this.versionName = versionName;
            this.lastUpdateTimeMs = lastUpdateTimeMs;
            this.apkPath = apkPath;
            this.apkSizeBytes = apkSizeBytes;
            this.apkSha256 = apkSha256;
            this.signingCertSha256 = signingCertSha256;
            this.indexedAtMs = indexedAtMs;
        }

        @Nullable
        public String getPackageName() {
            return packageName;
        }

        @Nullable
        public String getAppName() {
            return appName;
        }

        public boolean isSystemApp() {
            return systemApp;
        }

        public long getVersionCode() {
            return versionCode;
        }

        @Nullable
        public String getVersionName() {
            return versionName;
        }

        public long getLastUpdateTimeMs() {
            return lastUpdateTimeMs;
        }

        @Nullable
        public String getApkPath() {
            return apkPath;
        }

        public long getApkSizeBytes() {
            return apkSizeBytes;
        }

        @Nullable
        public String getApkSha256() {
            return apkSha256;
        }

        @Nullable
        public String getSigningCertSha256() {
            return signingCertSha256;
        }

        public long getIndexedAtMs() {
            return indexedAtMs;
        }

        public boolean matchesMetadata(
                long versionCode,
                long lastUpdateTimeMs,
                @NonNull String apkPath,
                long apkSizeBytes
        ) {
            return this.versionCode == versionCode
                    && this.lastUpdateTimeMs == lastUpdateTimeMs
                    && apkPath.equals(this.apkPath)
                    && this.apkSizeBytes == apkSizeBytes
                    && this.apkSha256 != null && !this.apkSha256.isEmpty();
        }
    }
}
