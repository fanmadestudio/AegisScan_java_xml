# AegisScan v1.2.0 — Dokumentasi Lengkap Aplikasi (Pure Java 17 & XML)

**AegisScan** adalah aplikasi Android berbasis **100% Pure Java 17 & Android XML (Material Components 3 + ViewBinding)** yang berfungsi sebagai alat **audit keamanan aplikasi dan perangkat secara lokal (*offline-first*)**. Aplikasi ini memindai seluruh aplikasi pengguna (non-sistem), memverifikasi sumber instalasi termasuk toko resmi dan sertifikat digital OEM, membedakan izin sensitif **Aktif (*granted*) vs Belum Aktif (*requested*)**, memeriksa status *live* **Layanan Aksesibilitas** dan **Device Admin**, mendeteksi aplikasi tersembunyi (*hidden apps*), menjalankan **Audit Keamanan Perangkat 6 Poin**, mengelola daftar **Whitelist**, mengindeks inventaris hash lokal tersembunyi, menyediakan **Laporan Audit Eksekutif** (*Multi-Activity*), serta pemeriksaan opsional ke **VirusTotal API v3**.

> **Disclaimer Keamanan:** AegisScan adalah alat edukasi dan audit privasi lokal, bukan pengganti antivirus penuh. Penilaian risiko didasarkan pada sumber instalasi, sertifikat OEM, dan izin yang diminta/diaktifkan aplikasi, sehingga dapat menghasilkan *false positive* maupun *false negative*. Seluruh pemindaian utama berjalan lokal di perangkat; satu-satunya data yang dikirim ke internet adalah *hash* SHA-256 file APK saat pengguna menekan tombol **Cek Hash di VirusTotal** (file APK tidak pernah diunggah).

---

## Daftar Isi

1. [Identitas & Spesifikasi Teknis](#1-identitas--spesifikasi-teknis)
2. [Dependensi & Library](#2-dependensi--library)
3. [Arsitektur Aplikasi](#3-arsitektur-aplikasi)
4. [Struktur Direktori & Peran File](#4-struktur-direktori--peran-file)
5. [Alur Pengguna & Multi-Activity UI](#5-alur-pengguna--multi-activity-ui)
6. [Mesin Pemindai & Kebijakan Penilaian Risiko (v1.2.0)](#6-mesin-pemindai--kebijakan-penilaian-risiko-v120)
7. [Katalog 12 Izin Sensitif Android (Aktif vs Belum Aktif)](#7-katalog-12-izin-sensitif-android-aktif-vs-belum-aktif)
8. [Audit Keamanan Perangkat (6 Indikator Sistem)](#8-audit-keamanan-perangkat-6-indikator-sistem)
9. [Manajemen Whitelist & Inventaris Hash Backend Tersembunyi](#9-manajemen-whitelist--inventaris-hash-backend-tersembunyi)
10. [Integrasi VirusTotal API v3 & Debugging Logcat](#10-integrasi-virustotal-api-v3--debugging-logcat)
11. [Desain UI/UX & Sistem Tema (Light / Dark Mode)](#11-desain-uiux--sistem-tema-light--dark-mode)
12. [Pengujian (Unit Testing JUnit 4 & UI Testing Espresso)](#12-pengujian-unit-testing-junit-4--ui-testing-espresso)
13. [Panduan Build & Instalasi](#13-panduan-build--instalasi)

---

## 1. Identitas & Spesifikasi Teknis

| Properti | Nilai |
| --- | --- |
| **Nama Aplikasi** | `AegisScan` |
| **Application ID / Namespace** | `com.security.aegisscan` |
| **Versi Aplikasi** | **`1.2.0`** (`versionCode = 4`) |
| **Bahasa Pemrograman** | **100% Pure Java 17** (tanpa Kotlin / Jetpack Compose) |
| **UI Toolkit** | Android XML (`res/layout/*.xml`) + Material Components 3 + **ViewBinding** |
| **Arsitektur & Concurrency** | MVVM (`AndroidViewModel`, `LiveData`/`MutableLiveData`, `ExecutorService`) |
| **Penyimpanan Lokal** | `SharedPreferences` (`SettingsManager`) & JSON internal (Gson) |
| **Minimum SDK (`minSdk`)** | API 24 (Android 7.0 Nougat) |
| **Target & Compile SDK** | API 35 (Android 15) |
| **Android Gradle Plugin (AGP)** | `8.7.3` |
| **Gradle Wrapper** | `8.10.2` |
| **Release Optimization** | `isMinifyEnabled = true`, `isShrinkResources = true` (ProGuard/R8) |
| **Backup Cloud/ADB** | Dinonaktifkan (`android:allowBackup="false"`) |

---

## 2. Dependensi & Library

Dikelola melalui Gradle Version Catalog (`gradle/libs.versions.toml`):

| Kategori | Dependensi | Versi | Fungsi |
| --- | --- | --- | --- |
| **UI & Layout** | `androidx.appcompat:appcompat` | `1.7.0` | Kompatibilitas Activity & Toolbar |
| **UI & Layout** | `com.google.android.material:material` | `1.12.0` | Material 3 (`MaterialCardView`, `ChipGroup`, `MaterialButton`, `LinearProgressIndicator`, `Snackbar`, `MaterialAlertDialogBuilder`) |
| **UI & Layout** | `androidx.constraintlayout:constraintlayout` | `2.2.0` | Layout item daftar aplikasi |
| **UI & Layout** | `androidx.recyclerview:recyclerview` | `1.3.2` | Daftar hasil pemindaian aplikasi |
| **UI & Layout** | `androidx.cardview:cardview` | `1.0.0` | Dukungan komponen kartu |
| **Arsitektur MVVM** | `androidx.lifecycle:lifecycle-viewmodel` | `2.8.7` | `AndroidViewModel` (`ScannerViewModel`) |
| **Arsitektur MVVM** | `androidx.lifecycle:lifecycle-livedata` | `2.8.7` | State reaktif (`LiveData` / `MutableLiveData`) |
| **Networking & JSON** | `com.squareup.retrofit2:retrofit` | `2.11.0` | HTTP client VirusTotal API v3 (`Call<T>`) |
| **Networking & JSON** | `com.squareup.retrofit2:converter-gson` | `2.11.0` | Parsing JSON VirusTotal & inventaris hash lokal (Gson) |
| **Networking & JSON** | `com.squareup.okhttp3:logging-interceptor` | `4.12.0` | Logging HTTP level `BASIC` dengan redaksi header `x-apikey` |
| **Testing** | `junit:junit` | `4.13.2` | Unit test JVM (`RiskScoringUnitTest`, `DeviceSecurityAuditUnitTest`, `AppScannerEngineTest`) |
| **Testing** | `androidx.test.ext:junit` | `1.2.1` | Runner AndroidJUnit4 & `ActivityScenarioRule` |
| **Testing** | `androidx.test.espresso:espresso-core` | `3.6.1` | UI testing XML (`AegisScanUiTest`, `MainActivityUiTest`, `SettingsAndDetailUiTest`) |

---

## 3. Arsitektur Aplikasi

```mermaid
flowchart TD
    subgraph UI["UI Layer (4 Activities + Adapter — XML & ViewBinding)"]
        Main["MainActivity<br/>(Dashboard, Audit Perangkat, Filter, Search)"]
        Detail["AppDetailActivity<br/>(Detail Risiko, Izin Aktif/Belum Aktif, SHA-256, VT, Whitelist)"]
        Settings["SettingsActivity<br/>(API Key, Manajemen Whitelist, Disclaimer)"]
        Report["SecurityReportActivity<br/>(Laporan Eksekutif 8 Extras & Share ACTION_SEND)"]
        Adapter["AppListAdapter<br/>(RecyclerView + Badge OEM/Whitelist/Hidden)"]
    end

    subgraph VM["ViewModel Layer"]
        SVM["ScannerViewModel<br/>(LiveData + SingleThread ExecutorService)"]
    end

    subgraph Data["Data Layer (Pure Java + Android Services)"]
        Engine["AppScannerEngine<br/>(PackageManager, Signature OEM, Live A11y/Admin)"]
        Policy["RiskScoringPolicy<br/>(Pure Java JVM-Testable)"]
        Audit["DeviceSecurityAuditor + DeviceSecurityEvaluator<br/>(6 Indikator Sistem + Share Formatter)"]
        Catalog["PermissionCatalog<br/>(12 Izin Sensitif)"]
        Cache["ScanCacheRepository<br/>(In-Memory Thread-Safe Singleton)"]
        Prefs["SettingsManager<br/>(SharedPreferences: API Key + Whitelist)"]
        Inv["AppHashInventoryRepository<br/>(Hidden Backend JSON + Atomic Write)"]
        Net["RetrofitClient + VirusTotalApi<br/>(GET /api/v3/files/{hash})"]
    end

    Main --> SVM
    Main --> Adapter
    Main -.->|"Explicit Intent (8 extras)"| Report
    Detail --> SVM
    Detail --> Cache
    Detail --> Prefs
    Settings --> Prefs
    Settings --> Cache

    SVM --> Engine
    SVM --> Audit
    SVM --> Cache
    SVM --> Prefs
    SVM --> Inv
    SVM --> Net
    Engine --> Policy
    Engine --> Catalog
```

---

## 4. Struktur Direktori & Peran File

```text
AegisScan_java_xml/
├── build.gradle.kts                                   # Root Gradle build script
├── settings.gradle.kts                                # Konfigurasi repository & modul (:app)
├── gradle.properties                                  # JVM args, AndroidX, nonTransitiveRClass
├── gradle/
│   ├── libs.versions.toml                             # Version Catalog dependensi & plugin
│   └── wrapper/gradle-wrapper.properties              # Gradle 8.10.2
├── dist/
│   └── app-debug.apk                                  # Build APK debug v1.2.0 siap uji
└── app/
    ├── build.gradle.kts                               # Modul app (versionCode=4, versionName="1.2.0", Java 17)
    ├── proguard-rules.pro                             # Aturan keep untuk Gson models & Retrofit2
    └── src/
        ├── main/
        │   ├── AndroidManifest.xml                    # Izin, <queries>, deklarasi 4 Activity
        │   ├── java/com/security/aegisscan/
        │   │   ├── data/
        │   │   │   ├── local/
        │   │   │   │   ├── AppHashInventoryRepository.java  # Backend inventaris hash JSON tersembunyi + cache sharing
        │   │   │   │   ├── ScanCacheRepository.java         # Singleton in-memory cache hasil scan, SHA-256 & whitelist
        │   │   │   │   └── SettingsManager.java             # SharedPreferences: VirusTotal API Key & Whitelist Set
        │   │   │   ├── model/
        │   │   │   │   ├── AppHashInventory.java            # Model JSON inventaris apk_sha256 & signing_cert_sha256
        │   │   │   │   ├── DeviceSecurityAudit.java         # Model hasil audit 6 indikator sistem perangkat
        │   │   │   │   ├── InstallSourceType.java           # Enum PLAY_STORE, TRUSTED_STORE, OEM_VERIFIED, SIDELOADED
        │   │   │   │   ├── PermissionStatus.java            # Model izin sensitif (granted vs requested, critical)
        │   │   │   │   ├── RiskLevel.java                   # Enum HIGH, MEDIUM, LOW
        │   │   │   │   ├── ScannedApp.java                  # POJO lengkap aplikasi hasil analisis v1.2.0
        │   │   │   │   └── VirusTotalResponse.java          # POJO respons VirusTotal API v3
        │   │   │   ├── remote/
        │   │   │   │   ├── RetrofitClient.java              # Singleton Retrofit + OkHttp + redaksi header x-apikey
        │   │   │   │   └── VirusTotalApi.java               # Endpoint GET api/v3/files/{hash}
        │   │   │   └── scanner/
        │   │   │       ├── AppScannerEngine.java            # Pemindai paket, toko resmi, OEM signature, live A11y/Admin
        │   │   │       ├── DeviceSecurityAuditor.java       # Pembaca 6 sinyal keamanan OS + Logcat AegisScan.Audit
        │   │   │       ├── DeviceSecurityEvaluator.java     # Pure Java evaluator 6 indikator + formatter laporan share
        │   │   │       ├── PermissionCatalog.java           # Katalog 12 izin sensitif (6 kritis, 6 biasa)
        │   │   │       └── RiskScoringPolicy.java           # Pure Java kebijakan skor risiko v1.2.0
        │   │   └── ui/
        │   │       ├── activities/
        │   │       │   ├── MainActivity.java                # Dashboard utama, audit perangkat, filter 5 chip, laporan
        │   │       │   ├── AppDetailActivity.java           # Detail risiko, izin aktif/belum aktif, VT, Whitelist, A11y
        │   │       │   ├── SettingsActivity.java            # API Key VirusTotal, Manajemen Whitelist, disclaimer
        │   │       │   └── SecurityReportActivity.java      # Laporan audit eksekutif (8 extras) & share ACTION_SEND
        │   │       ├── adapter/
        │   │       │   └── AppListAdapter.java              # Adapter RecyclerView + badge OEM/Whitelist/Hidden
        │   │       └── viewmodel/
        │   │           └── ScannerViewModel.java            # State MVVM + trigger background hash inventory
        │   └── res/
        │       ├── drawable/                                # Vector icons & shapes (pill, tile, gradient)
        │       ├── layout/
        │       │   ├── activity_main.xml                    # Dashboard (Summary + Device Audit + Scan/Report + 5 Chips)
        │       │   ├── activity_app_detail.xml              # Detail aplikasi + Whitelist + A11y + Uninstall
        │       │   ├── activity_settings.xml                # Pengaturan API Key + Manajemen Whitelist + Panduan
        │       │   ├── activity_security_report.xml         # Laporan audit eksekutif + tombol Bagikan Laporan
        │       │   ├── item_scanned_app.xml                 # Item kartu aplikasi + badge Tersembunyi
        │       │   ├── item_permission_detail.xml           # Item izin dengan pill AKTIF / BELUM AKTIF & KRITIS
        │       │   ├── item_device_audit.xml                # Item baris indikator audit perangkat
        │       │   └── item_whitelist_app.xml               # Item aplikasi Whitelist di Pengaturan
        │       ├── menu/menu_main.xml                       # Menu toolbar Pengaturan
        │       ├── values/                                  # colors.xml, strings.xml, themes.xml (Light Mode)
        │       └── values-night/                            # colors.xml, themes.xml (Dark Mode)
        ├── androidTest/java/com/security/aegisscan/
        │   ├── EspressoTestActions.java                     # Helper nestedScrollTo() untuk NestedScrollView
        │   ├── AegisScanUiTest.java                         # 5 Espresso UI Test utama v1.2.0 (Dashboard, Chips, Settings, Report)
        │   ├── MainActivityUiTest.java                      # 4 Espresso UI Test Dashboard
        │   └── SettingsAndDetailUiTest.java                 # 2 Espresso UI Test Settings & AppDetailActivity
        └── test/java/com/security/aegisscan/
            ├── RiskScoringUnitTest.java                     # 12 Unit Test JUnit 4 untuk RiskScoringPolicy
            ├── DeviceSecurityAuditUnitTest.java             # 9 Unit Test JUnit 4 untuk DeviceSecurityEvaluator, Catalog & Report
            └── AppScannerEngineTest.java                    # 6 Unit Test JUnit 4 untuk klasifikasi sumber & helper evaluasi
```

---

## 5. Alur Pengguna & Multi-Activity UI

1. **`MainActivity` (Dashboard Utama):**
   - **Ringkasan Keamanan (Summary Card):** Menampilkan *Total Aplikasi*, *Risiko Tinggi*, *Risiko Sedang*, dan *Sideloaded* (aplikasi Whitelist dikecualikan dari hitungan Risiko Tinggi/Sedang).
   - **Kartu Audit Keamanan Perangkat (6 Poin):** Menampilkan status keseluruhan (*Aman / Perhatian / Berisiko*), rincian 6 indikator yang dapat diperluas (*expand/collapse*), dan 3 tombol pintas Implicit Intent (*Kunci Layar*, *Opsi Pengembang*, *Aksesibilitas*).
   - **Aksi Utama:** Tombol **Mulai Pemindaian / Pindai Ulang** dan tombol **Laporan Audit** (meluncurkan `SecurityReportActivity` via Explicit Intent dengan 8 extra).
   - **Pencarian & 5 Filter Chips:** Pencarian nama/package secara *real-time* + seleksi tunggal 5 chip: **Semua**, **Tinggi**, **Sedang**, **Aman**, **Sideloaded**.
2. **`AppDetailActivity` (Detail Aplikasi):**
   - Header informasi paket lengkap dengan badge **Play Store / Toko Resmi / OEM Verified / Sideloaded**, **Risiko**, **Whitelist**, dan **Tersembunyi**.
   - Kartu alasan risiko asli (tetap ditampilkan sebagai edukasi meski aplikasi masuk Whitelist).
   - Daftar izin sensitif dengan pembeda visual **AKTIF** vs **BELUM AKTIF** dan tag **KRITIS**.
   - SHA-256 (memanfaatkan *cache sharing* dari inventaris hash backend tersembunyi) + **Cek Hash di VirusTotal**.
   - Tindakan cepat: tombol **Tandai Terpercaya (Whitelist) / Hapus dari Whitelist**, tombol **Buka Pengaturan Aksesibilitas** (`Settings.ACTION_ACCESSIBILITY_SETTINGS`, tampil bila aplikasi mendeklarasikan/mengaktifkan izin Aksesibilitas), dan tombol **Buka Pengaturan Aplikasi / Uninstall**.
3. **`SecurityReportActivity` (Laporan Audit Eksekutif):**
   - Menerima 8 data Explicit Intent: `EXTRA_TOTAL_APPS`, `EXTRA_HIGH_RISK_COUNT`, `EXTRA_MEDIUM_RISK_COUNT`, `EXTRA_LOW_RISK_COUNT`, `EXTRA_SIDELOADED_COUNT`, `EXTRA_HIDDEN_APPS_COUNT`, `EXTRA_DEVICE_AUDIT_SUMMARY`, dan `EXTRA_HIGH_RISK_APP_NAMES`.
   - Menampilkan statistik 6 metrik, status audit perangkat, daftar aplikasi berisiko tinggi, tombol **Bagikan Laporan Audit** (`Intent.ACTION_SEND` via `Intent.createChooser`), dan tombol **Kembali**.
4. **`SettingsActivity` (Pengaturan):**
   - Form penyimpanan VirusTotal API Key (`SharedPreferences`), **Manajemen Whitelist** (daftar + hapus per aplikasi), panduan mendapatkan API Key gratis, dan disclaimer keamanan.

---

## 6. Mesin Pemindai & Kebijakan Penilaian Risiko (v1.2.0)

### A. Filter Paket & Klasifikasi Sumber Instalasi (`AppScannerEngine`)
- Mengecualikan paket sistem (`FLAG_SYSTEM` dan `FLAG_UPDATED_SYSTEM_APP`) serta `com.security.aegisscan`.
- **Klasifikasi `InstallSourceType`:**
  - **`PLAY_STORE`:** `com.android.vending`.
  - **`TRUSTED_STORE`:** Samsung Galaxy Store (`com.sec.android.app.samsungapps`), Xiaomi GetApps (`com.xiaomi.mipicks`, `com.xiaomi.discover`), Huawei AppGallery (`com.huawei.appmarket`), OPPO/OnePlus (`com.heytap.market`, `com.oppo.market`), vivo (`com.bbk.appstore`, `com.vivo.appstore`), Amazon (`com.amazon.venezia`), F-Droid (`org.fdroid.fdroid`, `org.fdroid.fdroid.privileged`).
  - **`OEM_VERIFIED`:** Installer resmi bawaan (Samsung Preload, Smart Switch, Cloud, OMC, Software Update, Google Restore `com.google.android.apps.restore`, Android Provisioning `com.android.managedprovisioning`) **ATAU** kecocokan sertifikat digital (`PackageManager.checkSignatures(...) == SIGNATURE_MATCH`) dengan `"android"` atau paket toko/launcher sistem ber-`FLAG_SYSTEM`.
  - **`SIDELOADED`:** Di luar kategori di atas.
- **Hidden Apps:** `isHiddenApp = true` untuk aplikasi non-OEM dengan `getLaunchIntentForPackage(packageName) == null`.

### B. Matriks Evaluasi Risiko (`RiskScoringPolicy` — Pure Java)

| Sumber Instalasi | Kondisi | Tingkat Risiko |
| --- | --- | :---: |
| **`OEM_VERIFIED`** | Semua kondisi | **LOW (Aman)** |
| **`SIDELOADED`** | Aksesibilitas/Admin aktif **ATAU** ≥ 1 izin kritis (manifest/aktif) **ATAU** *hidden app* disertai izin sensitif | **HIGH (Tinggi)** |
| **`SIDELOADED`** | Sideloaded tanpa izin kritis | **MEDIUM (Sedang)** |
| **`PLAY_STORE` / `TRUSTED_STORE`** | (Aksesibilitas/Admin aktif **DAN** `READ_SMS`/`RECEIVE_SMS` aktif) **ATAU** ≥ 3 izin kritis aktif bersamaan | **HIGH (Tinggi)** |
| **`PLAY_STORE` / `TRUSTED_STORE`** | Aksesibilitas/Admin aktif **ATAU** 1–2 izin kritis aktif **ATAU** ≥ 4 izin sensitif biasa aktif **ATAU** ≥ 3 izin kritis tercantum di manifest | **MEDIUM (Sedang)** |
| **`PLAY_STORE` / `TRUSTED_STORE`** | Di luar kondisi di atas | **LOW (Aman)** |

---

## 7. Katalog 12 Izin Sensitif Android (Aktif vs Belum Aktif)

`AppScannerEngine` membedakan izin yang benar-benar **aktif** (`REQUESTED_PERMISSION_GRANTED` / `checkPermission`, serta cek *live* ke `AccessibilityManager` & `DevicePolicyManager`) dari izin yang sekadar tercantum di manifest (**belum aktif**):

- **6 Izin Kritis:** `READ_SMS`, `RECEIVE_SMS`, `BIND_ACCESSIBILITY_SERVICE`, `SYSTEM_ALERT_WINDOW`, `REQUEST_INSTALL_PACKAGES`, `BIND_DEVICE_ADMIN`.
- **6 Izin Sensitif Biasa:** `SEND_SMS`, `READ_CALL_LOG`, `READ_CONTACTS`, `RECORD_AUDIO`, `CAMERA`, `ACCESS_FINE_LOCATION`.

---

## 8. Audit Keamanan Perangkat (6 Indikator Sistem)

Dievaluasi oleh `DeviceSecurityAuditor` + `DeviceSecurityEvaluator` (pure Java):

| No | Indikator | Sumber OS | Kriteria Status |
| :---: | --- | --- | --- |
| 1 | **Kunci Layar** | `KeyguardManager.isDeviceSecure()` | Aktif = `SAFE`, Tidak ada = `DANGER` |
| 2 | **USB Debugging (ADB)** | `Settings.Global.ADB_ENABLED` | Nonaktif = `SAFE`, Aktif = `WARNING` |
| 3 | **Opsi Pengembang** | `Settings.Global.DEVELOPMENT_SETTINGS_ENABLED` | Nonaktif = `SAFE`, Aktif = `WARNING` |
| 4 | **Enkripsi Penyimpanan** | `DevicePolicyManager.getStorageEncryptionStatus()` | Aktif = `SAFE`, Lainnya = `WARNING` |
| 5 | **Usia Patch Keamanan Android** | `Build.VERSION.SECURITY_PATCH` (`YYYY-MM-DD`) | ≤ 120 hari = `SAFE`, 121–365 hari / tidak terbaca = `WARNING`, > 365 hari = `DANGER` |
| 6 | **Aksesibilitas & Admin Non-OEM** | Hasil scan *live* Aksesibilitas & Device Admin | Tidak ada = `SAFE`, Ada toko resmi = `WARNING`, Ada sideloaded = `DANGER` |

---

## 9. Manajemen Whitelist & Inventaris Hash Backend Tersembunyi

- **Whitelist Manual (`SettingsManager`):** Disimpan sebagai `Set<String>` di `SharedPreferences` (`aegisscan_settings`). Aplikasi Whitelist dikecualikan dari hitungan peringatan Risiko Tinggi/Sedang di Summary Card Dashboard dan menampilkan badge **Whitelist**, namun alasan risiko asli tetap ditampilkan di `AppDetailActivity` sebagai edukasi.
- **Inventaris Hash Backend Lokal Tersembunyi (`AppHashInventoryRepository`):**
  - Berjalan otomatis di background thread (`ExecutorService`) saat aplikasi dibuka dan setiap selesai pemindaian, tanpa elemen UI apa pun.
  - Mengindeks **seluruh aplikasi (user + sistem)** untuk menghitung `apk_sha256` secara *streaming* (`new byte[8192]`) dan `signing_cert_sha256`.
  - Disimpan dalam format JSON (Gson) ke `filesDir/backend/app_hash_inventory.json` dengan **caching inkremental** (`version_code`, `last_update_time_ms`, `apk_path`, `apk_size_bytes`) dan **atomic write** (`.tmp` → `renameTo` dalam blok `synchronized`).
  - Mendukung *cache sharing*: `ScannerViewModel.loadSha256(...)` langsung memakai `apk_sha256` yang sudah terindeks tanpa menghitung ulang.

---

## 10. Integrasi VirusTotal API v3 & Debugging Logcat

- **VirusTotal API v3:** `GET https://www.virustotal.com/api/v3/files/{hash}` dengan header `x-apikey`, timeout 20s connect / 30s read, redaksi header `x-apikey` pada `HttpLoggingInterceptor` (`Level.BASIC`), serta penanganan status HTTP `200`, `404`, `401`, `403`, `429`, dan `IOException`.
- **Structured Logcat:**
  - `AegisScan.Scanner` (`AppScannerEngine`): total paket, jumlah aplikasi pengguna, durasi pemindaian (ms), dan ringkasan risiko.
  - `AegisScan.Audit` (`DeviceSecurityAuditor`): ringkasan 6 indikator audit perangkat.
  - `AegisScan.Intent` (`MainActivity`, `AppDetailActivity`, `SecurityReportActivity`): peluncuran Explicit & Implicit Intent.
  - API Key VirusTotal **tidak pernah dicetak** ke Logcat.

---

## 11. Desain UI/UX & Sistem Tema (Light / Dark Mode)

Menggunakan `Theme.Material3.DayNight.NoActionBar` (`Theme.AegisScan`) dengan palet **Cyber Security (Slate + Emerald)** yang mendukung Light Mode (`values/colors.xml`) dan Dark Mode (`values-night/colors.xml`), termasuk token semantik tambahan `color_badge_info` (OEM Verified / Toko Resmi / Whitelist) dan `color_badge_neutral` (izin Belum Aktif).

---

## 12. Pengujian (Unit Testing JUnit 4 & UI Testing Espresso)

### A. Unit Testing JVM (JUnit 4 — 27 Test Cases)
| Kelas Test | Jumlah Test | Cakupan |
| --- | :---: | --- |
| `RiskScoringUnitTest` | 12 | Seluruh skenario `RiskScoringPolicy` (OEM verified, sideloaded kritis/aksesibilitas/admin/hidden/non-kritis, toko resmi A11y+SMS, ≥ 3 izin kritis aktif, 1–2 izin kritis aktif, ≥ 4 izin biasa aktif, ≥ 3 izin kritis manifest, izin wajar). |
| `DeviceSecurityAuditUnitTest` | 9 | `DeviceSecurityEvaluator` (usia patch ≤ 120, 121–365, > 365 hari, format invalid; kunci layar; USB debugging; aksesibilitas/admin non-OEM), kelengkapan 12 izin `PermissionCatalog`, dan format teks laporan bagikan. |
| `AppScannerEngineTest` | 6 | Klasifikasi sumber instalasi (`PLAY_STORE`, `TRUSTED_STORE`, `OEM_VERIFIED`, `SIDELOADED`) dan delegasi evaluasi risiko. |

### B. UI Testing Espresso (AndroidJUnit4 — XML Views)
| Kelas Test | Jumlah Test | Cakupan |
| --- | :---: | --- |
| `AegisScanUiTest` | 5 | Komponen inti Dashboard + Kartu Audit Perangkat + tombol Laporan Audit; seleksi seluruh 5 Filter Chips (**Semua**, **Tinggi**, **Sedang**, **Aman**, **Sideloaded**); input teks pencarian (`etSearch`); navigasi ke `SettingsActivity` (form API Key + kartu Whitelist); peluncuran `SecurityReportActivity` via Explicit Intent dengan 8 extra dummy & tombol Bagikan Laporan. |
| `MainActivityUiTest` | 4 | Dashboard Summary Card, filter chips, input pencarian, dan menu toolbar Pengaturan. |
| `SettingsAndDetailUiTest` | 2 | Simpan/hapus API Key di `SettingsActivity` serta tampilan detail risiko, izin, SHA-256, dan aksi cepat di `AppDetailActivity`. |

---

## 13. Panduan Build & Instalasi

### Prasyarat
- **JDK 17**
- **Android SDK** platform **API 35** (`local.properties`)
- Perangkat Android / Emulator **API 24+**

### Perintah Gradle (Windows PowerShell / CMD)

```powershell
# Menjalankan seluruh unit test JUnit 4
.\gradlew.bat testDebugUnitTest

# Membangun APK Debug v1.2.0
.\gradlew.bat assembleDebug

# Membangun APK Espresso UI Test
.\gradlew.bat assembleDebugAndroidTest

# Menjalankan UI test Espresso pada perangkat/emulator terhubung
.\gradlew.bat connectedDebugAndroidTest

# Membangun APK Release (ter-minify R8/ProGuard)
.\gradlew.bat assembleRelease
```

> Build APK debug v1.2.0 terbaru tersedia di `dist/app-debug.apk`.
