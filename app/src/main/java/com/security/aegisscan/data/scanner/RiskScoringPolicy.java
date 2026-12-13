package com.security.aegisscan.data.scanner;

import androidx.annotation.NonNull;

import com.security.aegisscan.data.model.InstallSourceType;
import com.security.aegisscan.data.model.PermissionStatus;
import com.security.aegisscan.data.model.RiskLevel;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Kebijakan penilaian risiko murni (pure Java tanpa Android Context) agar mudah diuji di JVM.
 *
 * Aturan v1.2.0:
 * - OEM_VERIFIED -> LOW.
 * - SIDELOADED:
 *     - HIGH jika Aksesibilitas/Admin aktif ATAU meminta/mengaktifkan >= 1 izin kritis
 *       ATAU aplikasi tersembunyi (hidden app) disertai izin sensitif.
 *     - MEDIUM jika sideloaded tanpa izin kritis.
 * - PLAY_STORE / TRUSTED_STORE:
 *     - HIGH jika (Aksesibilitas/Admin aktif DAN READ_SMS/RECEIVE_SMS aktif)
 *       ATAU >= 3 izin kritis sedang aktif bersamaan.
 *     - MEDIUM jika Aksesibilitas/Admin aktif ATAU 1-2 izin kritis aktif
 *       ATAU >= 4 izin sensitif biasa aktif ATAU >= 3 izin kritis tercantum di manifest.
 *     - LOW di luar kondisi di atas.
 */
public final class RiskScoringPolicy {

    public static final class Result {
        @NonNull
        public final RiskLevel riskLevel;
        @NonNull
        public final List<String> reasons;

        public Result(@NonNull RiskLevel riskLevel, @NonNull List<String> reasons) {
            this.riskLevel = riskLevel;
            this.reasons = Collections.unmodifiableList(new ArrayList<>(reasons));
        }
    }

    private RiskScoringPolicy() {
    }

    @NonNull
    public static Result evaluate(
            @NonNull InstallSourceType installSourceType,
            @NonNull String installerName,
            @NonNull List<PermissionStatus> permissionStatuses,
            boolean isAccessibilityActive,
            boolean isDeviceAdminActive,
            boolean isHiddenApp
    ) {
        List<String> reasons = new ArrayList<>();

        if (installSourceType == InstallSourceType.OEM_VERIFIED) {
            reasons.add("Aplikasi ini terverifikasi berasal dari pabrikan/OEM resmi (" + installerName
                    + ") atau ditandatangani dengan sertifikat sistem terpercaya.");
            return new Result(RiskLevel.LOW, reasons);
        }

        List<PermissionStatus> manifestCritical = new ArrayList<>();
        List<PermissionStatus> grantedCritical = new ArrayList<>();
        List<PermissionStatus> manifestRegular = new ArrayList<>();
        List<PermissionStatus> grantedRegular = new ArrayList<>();
        boolean activeSmsGranted = false;

        for (PermissionStatus status : permissionStatuses) {
            if (status.isCritical()) {
                manifestCritical.add(status);
                if (status.isGranted()) {
                    grantedCritical.add(status);
                }
            } else {
                manifestRegular.add(status);
                if (status.isGranted()) {
                    grantedRegular.add(status);
                }
            }
            if (status.isGranted()
                    && (PermissionCatalog.READ_SMS.equals(status.getPermission())
                    || PermissionCatalog.RECEIVE_SMS.equals(status.getPermission()))) {
                activeSmsGranted = true;
            }
        }

        boolean hasActiveElevation = isAccessibilityActive || isDeviceAdminActive;
        boolean hasAnySensitive = !manifestCritical.isEmpty() || !manifestRegular.isEmpty();

        if (installSourceType == InstallSourceType.SIDELOADED) {
            boolean highRisk = hasActiveElevation
                    || !manifestCritical.isEmpty()
                    || (isHiddenApp && hasAnySensitive);

            if (highRisk) {
                reasons.add("Aplikasi dipasang dari luar toko resmi (sumber: " + installerName
                        + "), sehingga tidak melewati pemeriksaan keamanan toko resmi.");
                if (hasActiveElevation) {
                    reasons.add("Hak istimewa tinggi sedang AKTIF di sistem: "
                            + describeElevation(isAccessibilityActive, isDeviceAdminActive)
                            + ". Pada aplikasi sideloaded, kondisi ini sangat berisiko disalahgunakan malware.");
                }
                if (!manifestCritical.isEmpty()) {
                    reasons.add("Aplikasi meminta " + manifestCritical.size() + " izin kritis ("
                            + grantedCritical.size() + " aktif): " + joinLabels(manifestCritical)
                            + ". Kombinasi sumber tidak resmi dan izin kritis adalah pola umum malware.");
                }
                if (isHiddenApp && hasAnySensitive) {
                    reasons.add("Aplikasi tidak memiliki ikon di launcher (tersembunyi) namun meminta izin sensitif: "
                            + joinLabels(permissionStatuses) + ".");
                }
                return new Result(RiskLevel.HIGH, reasons);
            }

            reasons.add("Aplikasi dipasang dari luar toko resmi (sumber: " + installerName
                    + "), sehingga keasliannya tidak dapat dipastikan. Belum ditemukan izin kritis.");
            if (isHiddenApp) {
                reasons.add("Aplikasi tidak menampilkan ikon di launcher (tersembunyi).");
            }
            if (!manifestRegular.isEmpty()) {
                reasons.add("Aplikasi meminta izin sensitif biasa: " + joinLabels(manifestRegular)
                        + " (" + grantedRegular.size() + " aktif).");
            }
            return new Result(RiskLevel.MEDIUM, reasons);
        }

        // PLAY_STORE atau TRUSTED_STORE
        String storeDesc = installSourceType == InstallSourceType.PLAY_STORE
                ? "Google Play Store"
                : "toko resmi (" + installerName + ")";

        if ((hasActiveElevation && activeSmsGranted) || grantedCritical.size() >= 3) {
            if (hasActiveElevation && activeSmsGranted) {
                reasons.add("Aplikasi dari " + storeDesc + " memiliki kombinasi berbahaya yang sedang AKTIF: "
                        + describeElevation(isAccessibilityActive, isDeviceAdminActive)
                        + " bersamaan dengan akses SMS/OTP aktif.");
            }
            if (grantedCritical.size() >= 3) {
                reasons.add("Aplikasi dari " + storeDesc + " mengaktifkan " + grantedCritical.size()
                        + " izin kritis secara bersamaan: " + joinLabels(grantedCritical)
                        + ". Jumlah izin kritis aktif sebanyak ini sangat tidak wajar.");
            }
            if (isHiddenApp) {
                reasons.add("Aplikasi juga tidak memiliki ikon di launcher (tersembunyi).");
            }
            return new Result(RiskLevel.HIGH, reasons);
        }

        if (hasActiveElevation
                || (grantedCritical.size() >= 1 && grantedCritical.size() <= 2)
                || grantedRegular.size() >= 4
                || manifestCritical.size() >= 3) {
            if (hasActiveElevation) {
                reasons.add("Aplikasi dari " + storeDesc + " sedang mengaktifkan "
                        + describeElevation(isAccessibilityActive, isDeviceAdminActive)
                        + ". Pastikan hak kontrol sistem ini memang diperlukan.");
            }
            if (grantedCritical.size() >= 1 && grantedCritical.size() <= 2) {
                reasons.add("Aplikasi dari " + storeDesc + " memiliki " + grantedCritical.size()
                        + " izin kritis yang sedang aktif: " + joinLabels(grantedCritical)
                        + ". Periksa apakah izin tersebut sesuai fungsinya.");
            }
            if (grantedRegular.size() >= 4) {
                reasons.add("Aplikasi mengaktifkan " + grantedRegular.size()
                        + " izin sensitif biasa sekaligus: " + joinLabels(grantedRegular) + ".");
            }
            if (manifestCritical.size() >= 3 && grantedCritical.size() < 3) {
                reasons.add("Aplikasi mencantumkan " + manifestCritical.size()
                        + " izin kritis di manifest: " + joinLabels(manifestCritical)
                        + " (meski sebagian belum diaktifkan).");
            }
            if (isHiddenApp) {
                reasons.add("Aplikasi tidak menampilkan ikon di launcher (tersembunyi).");
            }
            return new Result(RiskLevel.MEDIUM, reasons);
        }

        reasons.add("Aplikasi berasal dari " + storeDesc + " dan tidak memiliki kombinasi izin berisiko aktif.");
        if (!manifestCritical.isEmpty()) {
            reasons.add("Terdapat " + manifestCritical.size()
                    + " izin kritis yang hanya tercantum di manifest (belum aktif): "
                    + joinLabels(manifestCritical) + ".");
        }
        return new Result(RiskLevel.LOW, reasons);
    }

    @NonNull
    private static String describeElevation(boolean accessibility, boolean deviceAdmin) {
        if (accessibility && deviceAdmin) {
            return "Layanan Aksesibilitas dan Administrator Perangkat";
        } else if (accessibility) {
            return "Layanan Aksesibilitas";
        } else {
            return "Administrator Perangkat";
        }
    }

    @NonNull
    private static String joinLabels(@NonNull List<PermissionStatus> list) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < list.size(); i++) {
            if (i > 0) {
                sb.append(", ");
            }
            sb.append(list.get(i).getLabel());
        }
        return sb.toString();
    }
}
