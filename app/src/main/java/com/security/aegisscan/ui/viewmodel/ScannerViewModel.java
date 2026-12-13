package com.security.aegisscan.ui.viewmodel;

import android.app.Application;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.lifecycle.AndroidViewModel;
import androidx.lifecycle.LiveData;
import androidx.lifecycle.MutableLiveData;

import com.security.aegisscan.data.local.AppHashInventoryRepository;
import com.security.aegisscan.data.local.ScanCacheRepository;
import com.security.aegisscan.data.local.SettingsManager;
import com.security.aegisscan.data.model.DeviceSecurityAudit;
import com.security.aegisscan.data.model.RiskLevel;
import com.security.aegisscan.data.model.ScannedApp;
import com.security.aegisscan.data.model.VirusTotalResponse;
import com.security.aegisscan.data.remote.RetrofitClient;
import com.security.aegisscan.data.remote.VirusTotalApi;
import com.security.aegisscan.data.scanner.AppScannerEngine;
import com.security.aegisscan.data.scanner.DeviceSecurityAuditor;

import java.io.IOException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

import retrofit2.Call;
import retrofit2.Callback;
import retrofit2.Response;

/**
 * ViewModel berbasis LiveData dan ExecutorService untuk pemindaian lokal v1.2.0,
 * audit perangkat 6 poin, manajemen Whitelist, inventaris hash tersembunyi,
 * filter/pencarian, kalkulasi SHA-256, dan pengecekan VirusTotal.
 */
public class ScannerViewModel extends AndroidViewModel {

    public enum AppFilter {
        ALL, HIGH, MEDIUM, LOW, SIDELOADED
    }

    public static final class ScanState {
        public enum Status { IDLE, SCANNING, COMPLETED }

        public final Status status;
        public final int progressPercent;
        public final int scannedCount;
        public final int totalCount;
        public final String currentApp;

        private ScanState(Status status, int progressPercent, int scannedCount, int totalCount, String currentApp) {
            this.status = status;
            this.progressPercent = progressPercent;
            this.scannedCount = scannedCount;
            this.totalCount = totalCount;
            this.currentApp = currentApp != null ? currentApp : "";
        }

        public static ScanState idle() {
            return new ScanState(Status.IDLE, 0, 0, 0, "");
        }

        public static ScanState scanning(int progressPercent, int scannedCount, int totalCount, String currentApp) {
            return new ScanState(Status.SCANNING, progressPercent, scannedCount, totalCount, currentApp);
        }

        public static ScanState completed() {
            return new ScanState(Status.COMPLETED, 100, 0, 0, "");
        }
    }

    public static final class ScanSummary {
        public final int total;
        public final int high;
        public final int medium;
        public final int low;
        public final int sideloaded;
        public final int hidden;
        public final int whitelisted;
        @NonNull
        public final ArrayList<String> highRiskAppNames;

        public ScanSummary(
                int total,
                int high,
                int medium,
                int low,
                int sideloaded,
                int hidden,
                int whitelisted,
                @NonNull List<String> highRiskAppNames
        ) {
            this.total = total;
            this.high = high;
            this.medium = medium;
            this.low = low;
            this.sideloaded = sideloaded;
            this.hidden = hidden;
            this.whitelisted = whitelisted;
            this.highRiskAppNames = new ArrayList<>(highRiskAppNames);
        }

        public static ScanSummary empty() {
            return new ScanSummary(0, 0, 0, 0, 0, 0, 0, Collections.<String>emptyList());
        }
    }

    public static final class HashState {
        public enum Status { LOADING, SUCCESS, ERROR }

        public final Status status;
        @Nullable
        public final String sha256;
        @Nullable
        public final String errorMessage;

        private HashState(Status status, @Nullable String sha256, @Nullable String errorMessage) {
            this.status = status;
            this.sha256 = sha256;
            this.errorMessage = errorMessage;
        }

        public static HashState loading() {
            return new HashState(Status.LOADING, null, null);
        }

        public static HashState success(@NonNull String sha256) {
            return new HashState(Status.SUCCESS, sha256, null);
        }

        public static HashState error(@NonNull String errorMessage) {
            return new HashState(Status.ERROR, null, errorMessage);
        }
    }

    public static final class VirusTotalState {
        public enum Status { IDLE, LOADING, RESULT, NOT_FOUND, ERROR }

        public final Status status;
        @Nullable
        public final VirusTotalResponse.LastAnalysisStats stats;
        @Nullable
        public final String message;

        private VirusTotalState(
                Status status,
                @Nullable VirusTotalResponse.LastAnalysisStats stats,
                @Nullable String message
        ) {
            this.status = status;
            this.stats = stats;
            this.message = message;
        }

        public static VirusTotalState idle() {
            return new VirusTotalState(Status.IDLE, null, null);
        }

        public static VirusTotalState loading() {
            return new VirusTotalState(Status.LOADING, null, null);
        }

        public static VirusTotalState result(@NonNull VirusTotalResponse.LastAnalysisStats stats) {
            return new VirusTotalState(Status.RESULT, stats, null);
        }

        public static VirusTotalState notFound() {
            return new VirusTotalState(Status.NOT_FOUND, null, null);
        }

        public static VirusTotalState error(@NonNull String message) {
            return new VirusTotalState(Status.ERROR, null, message);
        }
    }

    private final AppScannerEngine scannerEngine;
    private final DeviceSecurityAuditor deviceSecurityAuditor;
    private final ScanCacheRepository cacheRepository;
    private final SettingsManager settingsManager;
    private final AppHashInventoryRepository hashInventoryRepository;
    private final ExecutorService executorService;
    private final AtomicBoolean isScanning = new AtomicBoolean(false);

    private final MutableLiveData<ScanState> scanState = new MutableLiveData<>(ScanState.idle());
    private final MutableLiveData<ScanSummary> summary = new MutableLiveData<>(ScanSummary.empty());
    private final MutableLiveData<List<ScannedApp>> filteredApps = new MutableLiveData<>(Collections.<ScannedApp>emptyList());
    private final MutableLiveData<DeviceSecurityAudit> deviceAudit = new MutableLiveData<>();
    private final MutableLiveData<HashState> hashState = new MutableLiveData<>();
    private final MutableLiveData<VirusTotalState> virusTotalState = new MutableLiveData<>(VirusTotalState.idle());

    private List<ScannedApp> allScannedApps = Collections.emptyList();
    private AppFilter currentFilter = AppFilter.ALL;
    private String currentQuery = "";
    @Nullable
    private Call<VirusTotalResponse> activeVtCall;

    public ScannerViewModel(@NonNull Application application) {
        super(application);
        this.scannerEngine = new AppScannerEngine(application);
        this.deviceSecurityAuditor = new DeviceSecurityAuditor(application);
        this.cacheRepository = ScanCacheRepository.getInstance();
        this.settingsManager = new SettingsManager(application);
        this.hashInventoryRepository = AppHashInventoryRepository.getInstance(application);
        this.executorService = Executors.newSingleThreadExecutor();

        List<ScannedApp> cached = cacheRepository.getAll();
        if (!cached.isEmpty()) {
            allScannedApps = new ArrayList<>(cached);
            syncWhitelistIntoMemory();
            updateSummaryAndFilter();
            scanState.setValue(ScanState.completed());
        }

        refreshDeviceAudit();
        hashInventoryRepository.triggerBackgroundSync();
    }

    public LiveData<ScanState> getScanState() {
        return scanState;
    }

    public LiveData<ScanSummary> getSummary() {
        return summary;
    }

    public LiveData<List<ScannedApp>> getFilteredApps() {
        return filteredApps;
    }

    public LiveData<DeviceSecurityAudit> getDeviceAudit() {
        return deviceAudit;
    }

    public LiveData<HashState> getHashState() {
        return hashState;
    }

    public LiveData<VirusTotalState> getVirusTotalState() {
        return virusTotalState;
    }

    public boolean hasActiveFilterOrQuery() {
        return currentFilter != AppFilter.ALL || !currentQuery.trim().isEmpty();
    }

    public void refreshDeviceAudit() {
        executorService.execute(new Runnable() {
            @Override
            public void run() {
                DeviceSecurityAudit audit = deviceSecurityAuditor.runAudit(allScannedApps);
                deviceAudit.postValue(audit);
            }
        });
    }

    public void refreshWhitelistState() {
        if (allScannedApps.isEmpty()) {
            return;
        }
        syncWhitelistIntoMemory();
        updateSummaryAndFilter();
    }

    private void syncWhitelistIntoMemory() {
        Set<String> whitelist = settingsManager.getWhitelistedPackages();
        cacheRepository.syncWhitelist(whitelist);
        List<ScannedApp> copy = new ArrayList<>(allScannedApps);
        for (ScannedApp app : copy) {
            app.setWhitelisted(whitelist.contains(app.getPackageName()));
        }
        AppScannerEngine.sortScannedApps(copy);
        allScannedApps = copy;
    }

    public void startScan() {
        if (!isScanning.compareAndSet(false, true)) {
            return;
        }
        scanState.setValue(ScanState.scanning(0, 0, 0, ""));

        executorService.execute(new Runnable() {
            @Override
            public void run() {
                try {
                    Set<String> whitelist = settingsManager.getWhitelistedPackages();
                    List<ScannedApp> scanned = scannerEngine.scanInstalledUserApps(
                            new AppScannerEngine.ScanProgressListener() {
                                @Override
                                public void onProgress(int count, int total, @NonNull String currentAppName) {
                                    int pct = total == 0 ? 100 : (int) ((count * 100L) / total);
                                    scanState.postValue(ScanState.scanning(pct, count, total, currentAppName));
                                }
                            },
                            whitelist
                    );
                    cacheRepository.replaceAll(scanned);
                    allScannedApps = scanned;
                    updateSummaryAndFilter();
                    DeviceSecurityAudit audit = deviceSecurityAuditor.runAudit(scanned);
                    deviceAudit.postValue(audit);
                    scanState.postValue(ScanState.completed());
                    hashInventoryRepository.triggerBackgroundSync();
                } catch (Exception e) {
                    scanState.postValue(ScanState.idle());
                } finally {
                    isScanning.set(false);
                }
            }
        });
    }

    public void setFilter(@NonNull AppFilter filter) {
        if (currentFilter != filter) {
            currentFilter = filter;
            applyFilterAndSearch();
        }
    }

    public void setSearchQuery(@Nullable String query) {
        String normalized = query != null ? query : "";
        if (!currentQuery.equals(normalized)) {
            currentQuery = normalized;
            applyFilterAndSearch();
        }
    }

    private void updateSummaryAndFilter() {
        int total = allScannedApps.size();
        int high = 0;
        int medium = 0;
        int low = 0;
        int sideloaded = 0;
        int hidden = 0;
        int whitelisted = 0;
        List<String> highNames = new ArrayList<>();

        for (ScannedApp app : allScannedApps) {
            if (app.isWhitelisted()) {
                whitelisted++;
                low++;
            } else {
                RiskLevel level = app.getRiskLevel();
                if (level == RiskLevel.HIGH) {
                    high++;
                    highNames.add(app.getAppName() + " (" + app.getPackageName() + ")");
                } else if (level == RiskLevel.MEDIUM) {
                    medium++;
                } else {
                    low++;
                }
            }
            if (app.isSideloaded()) {
                sideloaded++;
            }
            if (app.isHiddenApp()) {
                hidden++;
            }
        }
        summary.postValue(new ScanSummary(total, high, medium, low, sideloaded, hidden, whitelisted, highNames));
        applyFilterAndSearch();
    }

    private void applyFilterAndSearch() {
        String q = currentQuery.trim().toLowerCase(Locale.getDefault());
        List<ScannedApp> result = new ArrayList<>();

        for (ScannedApp app : allScannedApps) {
            RiskLevel effective = app.getEffectiveRiskLevel();
            boolean matchesFilter;
            switch (currentFilter) {
                case HIGH:
                    matchesFilter = effective == RiskLevel.HIGH;
                    break;
                case MEDIUM:
                    matchesFilter = effective == RiskLevel.MEDIUM;
                    break;
                case LOW:
                    matchesFilter = effective == RiskLevel.LOW;
                    break;
                case SIDELOADED:
                    matchesFilter = app.isSideloaded();
                    break;
                case ALL:
                default:
                    matchesFilter = true;
                    break;
            }

            if (!matchesFilter) {
                continue;
            }

            if (q.isEmpty()
                    || app.getAppName().toLowerCase(Locale.getDefault()).contains(q)
                    || app.getPackageName().toLowerCase(Locale.getDefault()).contains(q)) {
                result.add(app);
            }
        }
        filteredApps.postValue(result);
    }

    /**
     * Memuat SHA-256 APK: cek cache objek -> cek inventaris backend tersembunyi -> hitung streaming.
     */
    public void loadSha256(@NonNull final ScannedApp app) {
        String existing = app.getSha256Hash();
        if (existing != null && !existing.isEmpty()) {
            hashState.setValue(HashState.success(existing));
            return;
        }

        hashState.setValue(HashState.loading());
        executorService.execute(new Runnable() {
            @Override
            public void run() {
                String indexed = hashInventoryRepository.findApkSha256(
                        app.getPackageName(), app.getApkPath());
                if (indexed != null && !indexed.isEmpty()) {
                    cacheRepository.updateSha256(app.getPackageName(), indexed);
                    hashState.postValue(HashState.success(indexed));
                    return;
                }
                try {
                    String sha256 = AppScannerEngine.calculateSha256(app.getApkPath());
                    cacheRepository.updateSha256(app.getPackageName(), sha256);
                    hashState.postValue(HashState.success(sha256));
                } catch (IOException e) {
                    hashState.postValue(HashState.error("Gagal membaca file APK untuk menghitung hash."));
                }
            }
        });
    }

    /**
     * Mengecek hash SHA-256 ke VirusTotal API v3 secara asynchronous.
     */
    public void checkVirusTotal(@NonNull String sha256, @NonNull String apiKey) {
        if (activeVtCall != null) {
            activeVtCall.cancel();
        }
        virusTotalState.setValue(VirusTotalState.loading());

        VirusTotalApi api = RetrofitClient.getVirusTotalApi();
        Call<VirusTotalResponse> call = api.getFileReport(sha256, apiKey.trim());
        activeVtCall = call;

        call.enqueue(new Callback<VirusTotalResponse>() {
            @Override
            public void onResponse(
                    @NonNull Call<VirusTotalResponse> call,
                    @NonNull Response<VirusTotalResponse> response
            ) {
                if (call.isCanceled()) {
                    return;
                }
                if (response.isSuccessful()) {
                    VirusTotalResponse body = response.body();
                    VirusTotalResponse.LastAnalysisStats stats = null;
                    if (body != null && body.getData() != null && body.getData().getAttributes() != null) {
                        stats = body.getData().getAttributes().getLastAnalysisStats();
                    }
                    if (stats != null) {
                        virusTotalState.postValue(VirusTotalState.result(stats));
                    } else {
                        virusTotalState.postValue(VirusTotalState.error("Respons VirusTotal tidak memuat statistik analisis."));
                    }
                } else {
                    int code = response.code();
                    if (code == 404) {
                        virusTotalState.postValue(VirusTotalState.notFound());
                    } else if (code == 401) {
                        virusTotalState.postValue(VirusTotalState.error("API Key tidak valid. Periksa kembali di Pengaturan."));
                    } else if (code == 403) {
                        virusTotalState.postValue(VirusTotalState.error("Akses ditolak oleh VirusTotal (HTTP 403)."));
                    } else if (code == 429) {
                        virusTotalState.postValue(VirusTotalState.error(
                                "Kuota gratis VirusTotal habis (maks. 4 permintaan/menit & 500/hari). Coba lagi nanti."));
                    } else {
                        virusTotalState.postValue(VirusTotalState.error("VirusTotal mengembalikan kesalahan (HTTP " + code + ")."));
                    }
                }
            }

            @Override
            public void onFailure(@NonNull Call<VirusTotalResponse> call, @NonNull Throwable t) {
                if (call.isCanceled()) {
                    return;
                }
                if (t instanceof IOException) {
                    virusTotalState.postValue(VirusTotalState.error(
                            "Tidak dapat terhubung ke VirusTotal. Periksa koneksi internet Anda."));
                } else {
                    virusTotalState.postValue(VirusTotalState.error(
                            "Terjadi kesalahan: " + (t.getLocalizedMessage() != null ? t.getLocalizedMessage() : "tidak diketahui")));
                }
            }
        });
    }

    @Override
    protected void onCleared() {
        super.onCleared();
        if (activeVtCall != null) {
            activeVtCall.cancel();
        }
        executorService.shutdownNow();
    }
}
