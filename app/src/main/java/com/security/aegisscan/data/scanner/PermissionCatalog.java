package com.security.aegisscan.data.scanner;

import androidx.annotation.NonNull;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Katalog 12 izin sensitif Android beserta penjelasan bahayanya dalam Bahasa Indonesia.
 */
public final class PermissionCatalog {

    public static final String READ_SMS = "android.permission.READ_SMS";
    public static final String RECEIVE_SMS = "android.permission.RECEIVE_SMS";
    public static final String SEND_SMS = "android.permission.SEND_SMS";
    public static final String BIND_ACCESSIBILITY_SERVICE = "android.permission.BIND_ACCESSIBILITY_SERVICE";
    public static final String SYSTEM_ALERT_WINDOW = "android.permission.SYSTEM_ALERT_WINDOW";
    public static final String REQUEST_INSTALL_PACKAGES = "android.permission.REQUEST_INSTALL_PACKAGES";
    public static final String READ_CALL_LOG = "android.permission.READ_CALL_LOG";
    public static final String READ_CONTACTS = "android.permission.READ_CONTACTS";
    public static final String RECORD_AUDIO = "android.permission.RECORD_AUDIO";
    public static final String CAMERA = "android.permission.CAMERA";
    public static final String ACCESS_FINE_LOCATION = "android.permission.ACCESS_FINE_LOCATION";
    public static final String BIND_DEVICE_ADMIN = "android.permission.BIND_DEVICE_ADMIN";

    public static final class Info {
        private final String permission;
        private final String label;
        private final String description;
        private final boolean critical;

        public Info(String permission, String label, String description, boolean critical) {
            this.permission = permission;
            this.label = label;
            this.description = description;
            this.critical = critical;
        }

        public String getPermission() {
            return permission;
        }

        public String getLabel() {
            return label;
        }

        public String getDescription() {
            return description;
        }

        public boolean isCritical() {
            return critical;
        }
    }

    private static final List<Info> ALL_LIST = Collections.unmodifiableList(Arrays.asList(
            new Info(
                    READ_SMS, "Membaca SMS",
                    "Dapat membaca seluruh isi SMS, termasuk kode OTP dan pesan dari bank. Sering disalahgunakan untuk mencuri OTP.",
                    true
            ),
            new Info(
                    RECEIVE_SMS, "Menerima SMS",
                    "Dapat mencegat SMS yang masuk sebelum Anda melihatnya, termasuk kode verifikasi (OTP).",
                    true
            ),
            new Info(
                    BIND_ACCESSIBILITY_SERVICE, "Layanan Aksesibilitas",
                    "Dapat membaca isi layar, mencatat ketikan, dan mengontrol aplikasi lain atas nama Anda. Izin favorit malware perbankan.",
                    true
            ),
            new Info(
                    SYSTEM_ALERT_WINDOW, "Tampil di Atas Aplikasi Lain",
                    "Dapat menampilkan jendela di atas aplikasi lain, sehingga bisa dipakai membuat halaman login palsu (overlay attack).",
                    true
            ),
            new Info(
                    REQUEST_INSTALL_PACKAGES, "Memasang Aplikasi Lain",
                    "Dapat meminta pemasangan APK lain, sehingga berpotensi mengunduh dan memasang malware tambahan.",
                    true
            ),
            new Info(
                    BIND_DEVICE_ADMIN, "Administrator Perangkat",
                    "Dapat mengunci layar, menghapus data, dan menyulitkan proses uninstall. Sering dipakai ransomware.",
                    true
            ),
            new Info(
                    SEND_SMS, "Mengirim SMS",
                    "Dapat mengirim SMS tanpa sepengetahuan Anda, misalnya ke nomor premium yang menguras pulsa.",
                    false
            ),
            new Info(
                    READ_CALL_LOG, "Membaca Riwayat Panggilan",
                    "Dapat melihat siapa saja yang Anda telepon atau yang menelepon Anda.",
                    false
            ),
            new Info(
                    READ_CONTACTS, "Membaca Kontak",
                    "Dapat membaca seluruh daftar kontak Anda, yang bisa dipakai untuk spam atau penipuan.",
                    false
            ),
            new Info(
                    RECORD_AUDIO, "Merekam Suara (Mikrofon)",
                    "Dapat merekam suara di sekitar Anda, termasuk percakapan pribadi.",
                    false
            ),
            new Info(
                    CAMERA, "Mengakses Kamera",
                    "Dapat mengambil foto atau video menggunakan kamera perangkat.",
                    false
            ),
            new Info(
                    ACCESS_FINE_LOCATION, "Lokasi Akurat (GPS)",
                    "Dapat melacak posisi Anda secara akurat dan terus-menerus.",
                    false
            )
    ));

    private static final Map<String, Info> BY_NAME;
    private static final Set<String> CRITICAL_SET;
    private static final Set<String> REGULAR_SET;
    private static final Set<String> COMPONENT_SET;
    private static final Map<String, Integer> ORDER_MAP;

    static {
        Map<String, Info> byName = new HashMap<>();
        Set<String> critical = new HashSet<>();
        Set<String> regular = new HashSet<>();
        Map<String, Integer> order = new HashMap<>();

        for (int i = 0; i < ALL_LIST.size(); i++) {
            Info info = ALL_LIST.get(i);
            byName.put(info.getPermission(), info);
            order.put(info.getPermission(), i);
            if (info.isCritical()) {
                critical.add(info.getPermission());
            } else {
                regular.add(info.getPermission());
            }
        }

        BY_NAME = Collections.unmodifiableMap(byName);
        CRITICAL_SET = Collections.unmodifiableSet(critical);
        REGULAR_SET = Collections.unmodifiableSet(regular);
        ORDER_MAP = Collections.unmodifiableMap(order);

        Set<String> component = new HashSet<>();
        component.add(BIND_ACCESSIBILITY_SERVICE);
        component.add(BIND_DEVICE_ADMIN);
        COMPONENT_SET = Collections.unmodifiableSet(component);
    }

    private PermissionCatalog() {
    }

    @NonNull
    public static List<Info> getAllInfos() {
        return ALL_LIST;
    }

    public static boolean isMonitored(String permission) {
        return permission != null && BY_NAME.containsKey(permission);
    }

    public static boolean isCritical(String permission) {
        return permission != null && CRITICAL_SET.contains(permission);
    }

    public static boolean isRegular(String permission) {
        return permission != null && REGULAR_SET.contains(permission);
    }

    public static boolean isComponentPermission(String permission) {
        return permission != null && COMPONENT_SET.contains(permission);
    }

    public static int orderOf(String permission) {
        Integer idx = ORDER_MAP.get(permission);
        return idx != null ? idx : Integer.MAX_VALUE;
    }

    @NonNull
    public static String labelOf(String permission) {
        Info info = BY_NAME.get(permission);
        if (info != null) {
            return info.getLabel();
        }
        if (permission == null) {
            return "";
        }
        int dot = permission.lastIndexOf('.');
        return dot >= 0 ? permission.substring(dot + 1) : permission;
    }

    @NonNull
    public static Info infoOf(String permission) {
        Info info = BY_NAME.get(permission);
        if (info != null) {
            return info;
        }
        return new Info(
                permission != null ? permission : "",
                labelOf(permission),
                "Izin sensitif yang perlu diperhatikan.",
                false
        );
    }
}
