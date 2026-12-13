package com.security.aegisscan.data.scanner;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import com.security.aegisscan.data.model.DeviceSecurityAudit;
import com.security.aegisscan.data.model.DeviceSecurityAudit.ActionTarget;
import com.security.aegisscan.data.model.DeviceSecurityAudit.CheckItem;
import com.security.aegisscan.data.model.DeviceSecurityAudit.Status;

import java.util.ArrayList;
import java.util.Calendar;
import java.util.GregorianCalendar;
import java.util.List;
import java.util.Locale;
import java.util.TimeZone;
import java.util.concurrent.TimeUnit;

/**
 * Evaluator murni (pure Java tanpa Android Context) untuk 6 indikator audit keamanan perangkat
 * serta formatter teks laporan audit yang dibagikan via Implicit Intent.
 */
public final class DeviceSecurityEvaluator {

    public static final int PATCH_SAFE_MAX_DAYS = 120;
    public static final int PATCH_WARNING_MAX_DAYS = 365;

    public static final class Snapshot {
        public final boolean deviceSecure;
        public final boolean adbEnabled;
        public final boolean developerOptionsEnabled;
        public final boolean storageEncrypted;
        @Nullable
        public final String securityPatchLevel;
        public final long referenceTimeMillis;
        public final int nonOemOfficialElevatedCount;
        public final int nonOemSideloadedElevatedCount;

        public Snapshot(
                boolean deviceSecure,
                boolean adbEnabled,
                boolean developerOptionsEnabled,
                boolean storageEncrypted,
                @Nullable String securityPatchLevel,
                long referenceTimeMillis,
                int nonOemOfficialElevatedCount,
                int nonOemSideloadedElevatedCount
        ) {
            this.deviceSecure = deviceSecure;
            this.adbEnabled = adbEnabled;
            this.developerOptionsEnabled = developerOptionsEnabled;
            this.storageEncrypted = storageEncrypted;
            this.securityPatchLevel = securityPatchLevel;
            this.referenceTimeMillis = referenceTimeMillis;
            this.nonOemOfficialElevatedCount = nonOemOfficialElevatedCount;
            this.nonOemSideloadedElevatedCount = nonOemSideloadedElevatedCount;
        }
    }

    private DeviceSecurityEvaluator() {
    }

    @NonNull
    public static DeviceSecurityAudit evaluate(@NonNull Snapshot snapshot) {
        List<CheckItem> items = new ArrayList<>(6);

        // 1. Kunci Layar
        if (snapshot.deviceSecure) {
            items.add(new CheckItem(
                    "lock_screen",
                    "Kunci Layar",
                    Status.SAFE,
                    "Perangkat dilindungi PIN, pola, sandi, atau biometrik.",
                    null,
                    ActionTarget.NONE
            ));
        } else {
            items.add(new CheckItem(
                    "lock_screen",
                    "Kunci Layar",
                    Status.DANGER,
                    "Kunci layar belum aktif. Siapa pun dapat membuka perangkat ini.",
                    "Atur Kunci Layar",
                    ActionTarget.SECURITY_SETTINGS
            ));
        }

        // 2. USB Debugging (ADB)
        if (!snapshot.adbEnabled) {
            items.add(new CheckItem(
                    "adb",
                    "USB Debugging (ADB)",
                    Status.SAFE,
                    "USB Debugging nonaktif.",
                    null,
                    ActionTarget.NONE
            ));
        } else {
            items.add(new CheckItem(
                    "adb",
                    "USB Debugging (ADB)",
                    Status.WARNING,
                    "USB Debugging aktif. Nonaktifkan bila tidak sedang mengembangkan aplikasi.",
                    "Opsi Pengembang",
                    ActionTarget.DEVELOPER_SETTINGS
            ));
        }

        // 3. Opsi Pengembang
        if (!snapshot.developerOptionsEnabled) {
            items.add(new CheckItem(
                    "dev_options",
                    "Opsi Pengembang",
                    Status.SAFE,
                    "Opsi Pengembang nonaktif.",
                    null,
                    ActionTarget.NONE
            ));
        } else {
            items.add(new CheckItem(
                    "dev_options",
                    "Opsi Pengembang",
                    Status.WARNING,
                    "Opsi Pengembang aktif. Sebaiknya dimatikan untuk penggunaan harian.",
                    "Opsi Pengembang",
                    ActionTarget.DEVELOPER_SETTINGS
            ));
        }

        // 4. Enkripsi Penyimpanan
        if (snapshot.storageEncrypted) {
            items.add(new CheckItem(
                    "encryption",
                    "Enkripsi Penyimpanan",
                    Status.SAFE,
                    "Penyimpanan perangkat terenkripsi aktif.",
                    null,
                    ActionTarget.NONE
            ));
        } else {
            items.add(new CheckItem(
                    "encryption",
                    "Enkripsi Penyimpanan",
                    Status.WARNING,
                    "Status enkripsi penyimpanan belum aktif atau tidak terdeteksi penuh.",
                    "Keamanan",
                    ActionTarget.SECURITY_SETTINGS
            ));
        }

        // 5. Usia Patch Keamanan Android
        items.add(evaluateSecurityPatch(snapshot.securityPatchLevel, snapshot.referenceTimeMillis));

        // 6. Aksesibilitas & Device Admin Non-OEM
        if (snapshot.nonOemSideloadedElevatedCount > 0) {
            items.add(new CheckItem(
                    "elevated_apps",
                    "Aksesibilitas & Admin Non-OEM",
                    Status.DANGER,
                    snapshot.nonOemSideloadedElevatedCount
                            + " aplikasi sideloaded mengaktifkan Aksesibilitas/Admin Perangkat.",
                    "Cek Aksesibilitas",
                    ActionTarget.ACCESSIBILITY_SETTINGS
            ));
        } else if (snapshot.nonOemOfficialElevatedCount > 0) {
            items.add(new CheckItem(
                    "elevated_apps",
                    "Aksesibilitas & Admin Non-OEM",
                    Status.WARNING,
                    snapshot.nonOemOfficialElevatedCount
                            + " aplikasi toko resmi mengaktifkan Aksesibilitas/Admin Perangkat.",
                    "Cek Aksesibilitas",
                    ActionTarget.ACCESSIBILITY_SETTINGS
            ));
        } else {
            items.add(new CheckItem(
                    "elevated_apps",
                    "Aksesibilitas & Admin Non-OEM",
                    Status.SAFE,
                    "Tidak ada aplikasi non-OEM yang mengaktifkan Aksesibilitas atau Admin Perangkat.",
                    null,
                    ActionTarget.NONE
            ));
        }

        int safe = 0;
        int warning = 0;
        int danger = 0;
        for (CheckItem item : items) {
            if (item.getStatus() == Status.SAFE) {
                safe++;
            } else if (item.getStatus() == Status.WARNING) {
                warning++;
            } else {
                danger++;
            }
        }

        Status overall;
        if (danger > 0) {
            overall = Status.DANGER;
        } else if (warning > 0) {
            overall = Status.WARNING;
        } else {
            overall = Status.SAFE;
        }

        String summary = safe + " Aman • " + warning + " Perhatian • " + danger + " Berisiko";
        return new DeviceSecurityAudit(items, safe, warning, danger, overall, summary);
    }

    @NonNull
    public static CheckItem evaluateSecurityPatch(@Nullable String patchLevel, long referenceTimeMillis) {
        long ageDays = calculatePatchAgeDays(patchLevel, referenceTimeMillis);
        if (ageDays < 0) {
            return new CheckItem(
                    "security_patch",
                    "Patch Keamanan Android",
                    Status.WARNING,
                    "Tanggal patch keamanan tidak terbaca (" + (patchLevel != null ? patchLevel : "-") + ").",
                    null,
                    ActionTarget.NONE
            );
        }
        if (ageDays <= PATCH_SAFE_MAX_DAYS) {
            return new CheckItem(
                    "security_patch",
                    "Patch Keamanan Android",
                    Status.SAFE,
                    "Patch " + patchLevel + " (" + ageDays + " hari lalu) masih mutakhir.",
                    null,
                    ActionTarget.NONE
            );
        }
        if (ageDays <= PATCH_WARNING_MAX_DAYS) {
            return new CheckItem(
                    "security_patch",
                    "Patch Keamanan Android",
                    Status.WARNING,
                    "Patch " + patchLevel + " berusia " + ageDays + " hari. Periksa pembaruan sistem.",
                    null,
                    ActionTarget.NONE
            );
        }
        return new CheckItem(
                "security_patch",
                "Patch Keamanan Android",
                Status.DANGER,
                "Patch " + patchLevel + " sudah sangat usang (" + ageDays + " hari lalu).",
                null,
                ActionTarget.NONE
        );
    }

    /**
     * Menghitung usia patch keamanan dalam hari dari string berformat YYYY-MM-DD.
     * Mengembalikan -1 jika format tidak valid atau kosong.
     */
    public static long calculatePatchAgeDays(@Nullable String patchLevel, long referenceTimeMillis) {
        if (patchLevel == null) {
            return -1;
        }
        String trimmed = patchLevel.trim();
        if (trimmed.length() != 10 || trimmed.charAt(4) != '-' || trimmed.charAt(7) != '-') {
            return -1;
        }
        try {
            int year = Integer.parseInt(trimmed.substring(0, 4));
            int month = Integer.parseInt(trimmed.substring(5, 7));
            int day = Integer.parseInt(trimmed.substring(8, 10));
            if (year < 2010 || month < 1 || month > 12 || day < 1 || day > 31) {
                return -1;
            }

            GregorianCalendar cal = new GregorianCalendar(TimeZone.getTimeZone("UTC"), Locale.US);
            cal.setLenient(false);
            cal.clear();
            cal.set(year, month - 1, day, 0, 0, 0);
            long patchMillis = cal.getTimeInMillis();
            if (cal.get(Calendar.YEAR) != year
                    || cal.get(Calendar.MONTH) != (month - 1)
                    || cal.get(Calendar.DAY_OF_MONTH) != day) {
                return -1;
            }

            long diffDays = TimeUnit.MILLISECONDS.toDays(referenceTimeMillis - patchMillis);
            return Math.max(0, diffDays);
        } catch (Exception e) {
            return -1;
        }
    }

    /**
     * Menyusun teks laporan eksekutif yang siap dibagikan melalui Implicit Intent (ACTION_SEND).
     */
    @NonNull
    public static String formatShareReport(
            int totalApps,
            int highRiskCount,
            int mediumRiskCount,
            int lowRiskCount,
            int sideloadedCount,
            int hiddenAppsCount,
            @Nullable String deviceAuditSummary,
            @Nullable List<String> highRiskAppNames
    ) {
        StringBuilder sb = new StringBuilder();
        sb.append("=== Laporan Audit Keamanan AegisScan v1.2.0 ===\n\n");
        sb.append("Ringkasan Aplikasi:\n");
        sb.append("- Total Aplikasi Dipindai : ").append(totalApps).append("\n");
        sb.append("- Risiko Tinggi           : ").append(highRiskCount).append("\n");
        sb.append("- Risiko Sedang           : ").append(mediumRiskCount).append("\n");
        sb.append("- Risiko Aman             : ").append(lowRiskCount).append("\n");
        sb.append("- Sideloaded              : ").append(sideloadedCount).append("\n");
        sb.append("- Aplikasi Tersembunyi    : ").append(hiddenAppsCount).append("\n\n");

        sb.append("Status Audit Perangkat:\n");
        sb.append(deviceAuditSummary != null && !deviceAuditSummary.trim().isEmpty()
                ? deviceAuditSummary.trim()
                : "Belum tersedia").append("\n\n");

        sb.append("Daftar Aplikasi Berisiko Tinggi:\n");
        if (highRiskAppNames == null || highRiskAppNames.isEmpty()) {
            sb.append("- Tidak ditemukan aplikasi berisiko tinggi.\n");
        } else {
            for (int i = 0; i < highRiskAppNames.size(); i++) {
                sb.append(i + 1).append(". ").append(highRiskAppNames.get(i)).append("\n");
            }
        }

        sb.append("\nCatatan: Dihasilkan secara lokal oleh AegisScan (offline security audit).");
        return sb.toString();
    }
}
