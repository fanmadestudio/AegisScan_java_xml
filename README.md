# AegisScan — Dokumentasi Lengkap Aplikasi

**AegisScan** adalah aplikasi Android berbasis **Java & XML (Material 3)** yang berfungsi sebagai alat **audit keamanan dan privasi aplikasi lokal (*offline-first*)**. Aplikasi ini memindai seluruh aplikasi pengguna (non-sistem) yang terpasang pada perangkat, menganalisis sumber instalasi (*Google Play Store* vs *Sideloaded*), mengaudit 12 izin sensitif Android (termasuk izin berbasis komponen *Accessibility* & *Device Admin*), menghitung *hash* **SHA-256** file APK secara *streaming*, serta menyediakan pemeriksaan opsional ke **VirusTotal API v3**.

> **Disclaimer Keamanan:** AegisScan adalah alat edukasi dan audit privasi sederhana, bukan pengganti antivirus penuh. Penilaian risiko didasarkan pada heuristik sumber instalasi dan deklarasi izin, sehingga dapat menghasilkan *false positive* maupun *false negative*. Seluruh pemindaian utama berjalan lokal di perangkat; satu-satunya data yang dikirim ke internet adalah *hash* SHA-256 file APK saat pengguna secara eksplisit menekan tombol **Cek Hash di VirusTotal** (file APK tidak pernah diunggah).

---

## Daftar Isi

1. [Identitas & Spesifikasi Teknis](#1-identitas--spesifikasi-teknis)
2. [Dependensi & Library](#2-dependensi--library)
3. [Arsitektur Aplikasi](#3-arsitektur-aplikasi)
4. [Struktur Direktori & Peran File](#4-struktur-direktori--peran-file)
5. [Alur Pengguna & Detail Fitur UI](#5-alur-pengguna--detail-fitur-ui)
6. [Mesin Pemindai & Algoritma Penilaian Risiko](#6-mesin-pemindai--algoritma-penilaian-risiko)
7. [Katalog 12 Izin Sensitif Android](#7-katalog-12-izin-sensitif-android)
8. [Integrasi VirusTotal API v3](#8-integrasi-virustotal-api-v3)
9. [Konfigurasi Manifest, Keamanan & Privasi](#9-konfigurasi-manifest-keamanan--privasi)
10. [Desain UI/UX & Sistem Tema (Light / Dark Mode)](#10-desain-uiux--sistem-tema-light--dark-mode)
11. [Pengujian (Unit Testing & UI Testing)](#11-pengujian-unit-testing--ui-testing)
12. [Panduan Build & Instalasi](#12-panduan-build--instalasi)
13. [Batasan Saat Ini & Potensi Pengembangan](#13-batasan-saat-ini--potensi-pengembangan)

---

## 1. Identitas & Spesifikasi Teknis

| Properti | Nilai |
| --- | --- |
| **Nama Aplikasi** | `AegisScan` |
| **Application ID / Namespace** | `com.security.aegisscan` |
| **Versi Aplikasi** | `1.0.0` (`versionCode = 1`) |
| **Bahasa Pemrograman** | Java 17 (`sourceCompatibility` & `targetCompatibility = VERSION_17`) |
| **UI Toolkit** | Android XML Views + Material Components 3 + ViewBinding |
| **Minimum SDK (`minSdk`)** | API 24 (Android 7.0 Nougat) |
| **Target SDK (`targetSdk`)** | API 35 (Android 15) |
| **Compile SDK (`compileSdk`)** | API 35 |
| **Android Gradle Plugin (AGP)** | `8.7.3` |
| **Gradle Wrapper** | `8.10.2` |
| **Build Features** | `viewBinding = true` |
| **Release Optimization** | `isMinifyEnabled = true`, `isShrinkResources = true` (ProGuard/R8) |
| **Bahasa Antarmuka** | Bahasa Indonesia |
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
| **Networking** | `com.squareup.retrofit2:retrofit` | `2.11.0` | HTTP client untuk VirusTotal API v3 |
| **Networking** | `com.squareup.retrofit2:converter-gson` | `2.11.0` | Parsing JSON `VirusTotalResponse` |
| **Networking** | `com.squareup.okhttp3:logging-interceptor` | `4.12.0` | Logging HTTP level `BASIC` dengan redaksi header `x-apikey` |
| **Testing** | `junit:junit` | `4.13.2` | Unit test lokal (`AppScannerEngineTest`) |
| **Testing** | `androidx.test.ext:junit` | `1.2.1` | Instrumented test runner |
| **Testing** | `androidx.test.espresso:espresso-core` | `3.6.1` | UI instrumented test |

---

## 3. Arsitektur Aplikasi

AegisScan menerapkan pola **MVVM (Model–View–ViewModel)** dengan pemisahan lapisan (*layered architecture*) antara lapisan UI dan lapisan Data.

```mermaid
flowchart TD
    subgraph UI["UI Layer (Activities & Adapter)"]
        Main["MainActivity<br/>(Dashboard, Filter, Search)"]
        Detail["AppDetailActivity<br/>(Detail Risiko, Izin, SHA-256, VT)"]
        Settings["SettingsActivity<br/>(API Key, Panduan, Disclaimer)"]
        Adapter["AppListAdapter<br/>(RecyclerView + ViewBinding)"]
    end

    subgraph VM["ViewModel Layer"]
        SVM["ScannerViewModel<br/>(LiveData + SingleThread ExecutorService)"]
    end

    subgraph Data["Data Layer"]
        Engine["AppScannerEngine<br/>(PackageManager + Risk Engine + SHA-256)"]
        Catalog["PermissionCatalog<br/>(12 Izin Sensitif & Deskripsi)"]
        Cache["ScanCacheRepository<br/>(In-Memory Thread-Safe Singleton)"]
        Prefs["SettingsManager<br/>(SharedPreferences MODE_PRIVATE)"]
        Net["RetrofitClient + VirusTotalApi<br/>(GET /api/v3/files/{hash})"]
    end

    Main --> SVM
    Main --> Adapter
    Detail --> SVM
    Detail --> Cache
    Detail --> Prefs
    Settings --> Prefs

    SVM --> Engine
    SVM --> Cache
    SVM --> Net
    Engine --> Catalog
```

### Prinsip Desain Teknis Utama

1. **Pemrosesan Asinkron Aman (Anti-ANR):**
   - `ScannerViewModel` menggunakan `Executors.newSingleThreadExecutor()` untuk menjalankan pemindaian aplikasi dan perhitungan *hash* SHA-256 di *background thread*.
   - `AtomicBoolean isScanning` mencegah eksekusi pemindaian ganda secara bersamaan.
   - Permintaan jaringan VirusTotal berjalan asinkron via `Call.enqueue(...)` dari Retrofit dan otomatis dibatalkan (`activeVtCall.cancel()`) jika ada permintaan baru atau saat `ViewModel.onCleared()` dipanggil.
2. **Transfer Data Lintas Activity Tanpa Serialization Bottleneck:**
   - Objek `ScannedApp` menyimpan `Drawable icon` yang tidak efisien/tidak aman dikirim lewat `Intent` `Parcelable`/`Bundle` (berisiko `TransactionTooLargeException`).
   - Hasil pemindaian disimpan di `ScanCacheRepository` (singleton `LinkedHashMap` yang disinkronisasi). `MainActivity` cukup mengirim `packageName` melalui `Intent` (`EXTRA_PACKAGE_NAME`), lalu `AppDetailActivity` mengambil objek lengkapnya dari cache.
3. **Immutability pada Model:**
   - Daftar `dangerousPermissions` dan `riskReasons` pada `ScannedApp` dibungkus dengan `Collections.unmodifiableList(...)` agar tidak termutasi secara tidak sengaja.

---

## 4. Struktur Direktori & Peran File

```text
AegisScan_java_xml/
├── build.gradle.kts                         # Root Gradle build script
├── settings.gradle.kts                      # Konfigurasi repository & modul (:app)
├── gradle.properties                        # JVM args, AndroidX, nonTransitiveRClass
├── gradle/
│   ├── libs.versions.toml                   # Version Catalog dependensi & plugin
│   └── wrapper/gradle-wrapper.properties    # Gradle 8.10.2
├── dist/
│   └── app-debug.apk                        # Build APK debug siap uji
└── app/
    ├── build.gradle.kts                     # Konfigurasi modul aplikasi (SDK, Java 17, ViewBinding, deps)
    ├── proguard-rules.pro                   # Aturan keep untuk model Gson & Retrofit2
    └── src/
        ├── main/
        │   ├── AndroidManifest.xml          # Izin, <queries>, deklarasi 3 Activity
        │   ├── java/com/security/aegisscan/
        │   │   ├── data/
        │   │   │   ├── local/
        │   │   │   │   ├── ScanCacheRepository.java     # Singleton in-memory cache hasil scan & SHA-256
        │   │   │   │   └── SettingsManager.java         # Penyimpanan lokal API Key VirusTotal
        │   │   │   ├── model/
        │   │   │   │   ├── RiskLevel.java               # Enum HIGH, MEDIUM, LOW + label Indonesia
        │   │   │   │   ├── ScannedApp.java              # POJO data aplikasi hasil analisis
        │   │   │   │   └── VirusTotalResponse.java      # POJO JSON respons VirusTotal API v3
        │   │   │   ├── remote/
        │   │   │   │   ├── RetrofitClient.java          # Singleton Retrofit + OkHttp + header redaction
        │   │   │   │   └── VirusTotalApi.java           # Interface endpoint GET api/v3/files/{hash}
        │   │   │   └── scanner/
        │   │   │       ├── AppScannerEngine.java        # Pemindai PackageManager, evaluator risiko, SHA-256
        │   │   │       └── PermissionCatalog.java       # Katalog 12 izin sensitif (6 kritis, 6 biasa)
        │   │   └── ui/
        │   │       ├── activities/
        │   │       │   ├── MainActivity.java            # Dashboard utama & daftar aplikasi
        │   │       │   ├── AppDetailActivity.java       # Detail risiko, izin, hash, VirusTotal, aksi cepat
        │   │       │   └── SettingsActivity.java        # Konfigurasi API Key, panduan, disclaimer
        │   │       ├── adapter/
        │   │       │   └── AppListAdapter.java          # RecyclerView Adapter & helper badge pill
        │   │       └── viewmodel/
        │   │           └── ScannerViewModel.java        # State management (Scan, Summary, Filter, Hash, VT)
        │   └── res/
        │       ├── drawable/
        │       │   ├── bg_badge_pill.xml                # Latar badge bulat (pill) untuk status
        │       │   ├── bg_stat_tile.xml                 # Latar semi-transparan tile statistik
        │       │   ├── bg_summary_gradient.xml          # Gradien Cyber Slate untuk Summary Card
        │       │   ├── ic_copy.xml                      # Ikon salin hash
        │       │   ├── ic_launcher.xml                  # Ikon launcher aplikasi
        │       │   ├── ic_open_external.xml             # Ikon tautan eksternal
        │       │   ├── ic_search.xml                    # Ikon pencarian
        │       │   ├── ic_settings.xml                  # Ikon pengaturan di toolbar
        │       │   └── ic_shield.xml                    # Ikon perisai AegisScan
        │       ├── layout/
        │       │   ├── activity_main.xml                # Layout Dashboard (CoordinatorLayout + AppBarLayout)
        │       │   ├── activity_app_detail.xml          # Layout Detail Aplikasi (NestedScrollView + 5 Card)
        │       │   ├── activity_settings.xml            # Layout Pengaturan (3 Card)
        │       │   ├── item_scanned_app.xml             # Item kartu aplikasi di RecyclerView
        │       │   └── item_permission_detail.xml       # Item baris izin sensitif di halaman detail
        │       ├── menu/
        │       │   └── menu_main.xml                    # Menu toolbar MainActivity (ikon Pengaturan)
        │       ├── values/
        │       │   ├── colors.xml                       # Palet warna Light Mode & Summary Gradient
        │       │   ├── strings.xml                      # Seluruh teks UI Bahasa Indonesia
        │       │   └── themes.xml                       # Theme.AegisScan (Material3 Light)
        │       └── values-night/
        │           ├── colors.xml                       # Palet warna Dark Mode
        │           └── themes.xml                       # Theme.AegisScan (Material3 Dark)
        ├── androidTest/java/com/security/aegisscan/
        │   ├── EspressoTestActions.java                 # Helper ViewAction nestedScrollTo() untuk NestedScrollView
        │   ├── MainActivityUiTest.java                  # 4 Espresso UI Test untuk Dashboard (MainActivity)
        │   └── SettingsAndDetailUiTest.java             # 2 Espresso UI Test untuk SettingsActivity & AppDetailActivity
        └── test/java/com/security/aegisscan/
            └── AppScannerEngineTest.java                # 5 Unit Test JUnit 4 untuk evaluateRisk()
```

---

## 5. Alur Pengguna & Detail Fitur UI

```mermaid
flowchart LR
    A["MainActivity<br/>(Dashboard)"] -->|"Klik Mulai Pemindaian /<br/>Pindai Ulang"| B["Background Scan<br/>(Progress 0-100%)"]
    B --> C["Tampilkan Ringkasan &<br/>Daftar Aplikasi Terurut"]
    C -->|"Filter Chip /<br/>Pencarian"| C
    C -->|"Klik Item Aplikasi"| D["AppDetailActivity"]
    A -->|"Klik Ikon Pengaturan"| E["SettingsActivity"]
    D -->|"Auto-load di background"| F["Hitung SHA-256 APK"]
    F -->|"Salin Hash"| G["Clipboard + Snackbar"]
    F -->|"Cek Hash di VirusTotal"| H{"API Key<br/>Tersedia?"}
    H -->|"Tidak"| I["Dialog Arahkan ke<br/>SettingsActivity"]
    I --> E
    H -->|"Ya"| J["GET VirusTotal API v3"]
    J -->|"Ditemukan"| K["Tampilkan Statistik Vendor<br/>+ Tombol Web VirusTotal"]
    D -->|"Tindakan Cepat"| L["Android App Info<br/>(Cabut Izin / Uninstall)"]
```

### A. `MainActivity` (Dashboard Utama)
- **Toolbar:** Menampilkan ikon perisai (`ic_shield`), judul **AegisScan**, dan menu ikon **Pengaturan** (`action_settings`) menuju `SettingsActivity`.
- **Kartu Ringkasan Keamanan (*Summary Card*):** Kartu gradien gelap (*Cyber Slate*) dengan 4 ubin statistik secara *real-time*:
  1. **Total Aplikasi** (`tvStatTotal`)
  2. **Risiko Tinggi** (`tvStatHigh`)
  3. **Risiko Sedang** (`tvStatMedium`)
  4. **Sideloaded** (`tvStatSideloaded`)
- **Tombol Aksi Pemindaian (`btnStartScan`):**
  - Status `IDLE`: *"Mulai Pemindaian"*
  - Status `SCANNING`: Dinonaktifkan, menampilkan `"Memindai… X%"`, disertai `LinearProgressIndicator` dan status `"scanned/total • namaAplikasi"`.
  - Status `COMPLETED`: *"Pindai Ulang"*
- **Pencarian (`etSearch`):** Memfilter daftar secara *real-time* berdasarkan **nama aplikasi** maupun **package name** (*case-insensitive*).
- **Filter Chips (`chipGroupFilter`):** Seleksi tunggal (`singleSelection = true`, `selectionRequired = true`) dengan 4 opsi:
  - **Semua** (`ALL`)
  - **Tinggi** (`HIGH`)
  - **Sedang** (`MEDIUM`)
  - **Sideloaded** (`SIDELOADED`)
- **Daftar Aplikasi (`rvApps` / `AppListAdapter`):** Setiap item (`item_scanned_app.xml`) menampilkan ikon aplikasi, nama aplikasi, *badge* sumber instalasi (**Play Store** / **Sideloaded**), *badge* tingkat risiko (**Risiko Tinggi / Sedang / Aman**), dan jumlah izin berbahaya.
- **Penanganan Empty State (`tvEmptyState`):** Menampilkan pesan kontekstual sesuai kondisi (`IDLE`, `SCANNING`, hasil filter/pencarian kosong, atau tidak ada aplikasi pengguna).
- **Pemulihan Cache Otomatis:** Jika `ScannerViewModel` dibuat ulang sementara `ScanCacheRepository` sudah memiliki data, hasil pemindaian langsung dipulihkan tanpa perlu memindai ulang.

### B. `AppDetailActivity` (Detail Aplikasi)
Menerima `EXTRA_PACKAGE_NAME` dari `MainActivity` dan mengambil `ScannedApp` dari `ScanCacheRepository`. Jika cache kosong (misal proses dibunuh sistem), menampilkan `Toast` dan menutup halaman dengan aman.

Terdiri dari 5 kartu informasi dalam `NestedScrollView`:
1. **App Header Card:** Ikon 64dp, nama aplikasi, badge sumber instalasi & badge risiko, `Package Name` (*selectable*), `Versi`, `Sumber Instalasi`, dan `Path APK` (*selectable*).
2. **Risk Reasons Card:** Warna latar dan judul menyesuaikan tingkat risiko (Merah untuk Tinggi, Kuning/Oranye untuk Sedang, Hijau untuk Aman) beserta daftar poin alasan penilaian risiko.
3. **Izin Sensitif Card:** Menampilkan jumlah izin terdeteksi (`Izin Sensitif (N)`). Setiap izin (`item_permission_detail.xml`) menampilkan label Bahasa Indonesia, tag **KRITIS** (jika izin kritis), kode konstanta izin (mis. `READ_SMS`), dan penjelasan bahayanya.
4. **Analisis Hash & VirusTotal Card:**
   - Otomatis menghitung **SHA-256** file APK di *background* saat halaman dibuka (menggunakan nilai cache jika sudah pernah dihitung).
   - Tombol **Salin Hash** (`btnCopyHash`) menyalin ke clipboard dengan notifikasi `Snackbar`.
   - Tombol **Cek Hash di VirusTotal** (`btnCheckVirusTotal`): jika API Key belum diisi, memunculkan dialog `MaterialAlertDialogBuilder` dengan pintasan ke `SettingsActivity`.
   - Kartu hasil VirusTotal (`cardVtResult`) menampilkan rincian vendor (*Berbahaya*, *Mencurigakan*, *Tidak terdeteksi*, *Aman*) dengan warna semantik dan tombol **Lihat laporan lengkap di VirusTotal** (`https://www.virustotal.com/gui/file/{sha256}`).
5. **Tindakan Cepat Card:** Tombol merah **Buka Pengaturan Aplikasi / Uninstall** yang meluncurkan `Settings.ACTION_APPLICATION_DETAILS_SETTINGS` untuk `package:<packageName>` agar pengguna dapat menghentikan paksa, mencabut izin, atau menghapus aplikasi.

### C. `SettingsActivity` (Pengaturan)
Terdiri dari 3 kartu:
1. **API Key VirusTotal:** Input teks bertipe sandi (`textPassword` dengan `password_toggle`) dan tombol **Simpan**. Menyimpan atau menghapus (jika kosong) API key ke `SharedPreferences` (`aegisscan_settings`) melalui `SettingsManager`.
2. **Cara Mendapatkan API Key Gratis:** Panduan 4 langkah pendaftaran akun gratis VirusTotal (kuota 4 permintaan/menit & 500/hari) beserta tombol **Buka virustotal.com** menuju `https://www.virustotal.com/gui/join-us`.
3. **Disclaimer Keamanan:** Penjelasan keterbatasan heuristik dan jaminan privasi aplikasi.

---

## 6. Mesin Pemindai & Algoritma Penilaian Risiko

Seluruh logika inti berada di `com.security.aegisscan.data.scanner.AppScannerEngine`.

### A. Proses Pemindaian Paket (`scanInstalledUserApps`)
1. Mengambil seluruh paket terpasang dengan flag `PackageManager.GET_PERMISSIONS` (menggunakan `PackageManager.PackageInfoFlags.of(...)` pada Android 13 / API 33+ dan API lama pada Android < 13).
2. **Filter Aplikasi Pengguna:** Hanya menyertakan paket yang memenuhi:
   - `(applicationInfo.flags & ApplicationInfo.FLAG_SYSTEM) == 0` (non-sistem).
   - `!packageName.equals("com.security.aegisscan")` (mengecualikan AegisScan sendiri).
3. **Deteksi Sumber Instalasi (`resolveInstallerPackage` & `resolveInstallerName`):**
   - Pada Android 11+ (API 30+): menggunakan `getInstallSourceInfo(packageName)` dengan prioritas `getInstallingPackageName()`, *fallback* ke `getInitiatingPackageName()`.
   - Pada Android < 11: menggunakan `getInstallerPackageName(packageName)`.
   - Status **`isSideloaded`** bernilai `true` apabila `installerPackage` **bukan** `"com.android.vending"`.
   - Pemetaan nama sumber instalasi yang ramah pengguna:
     - `com.android.vending` → `"Google Play Store"`
     - `com.android.packageinstaller` / `com.google.android.packageinstaller` / `com.samsung.android.packageinstaller` → `"Package Installer (APK manual)"`
     - `null` atau kosong → `"Tidak diketahui (instalasi manual / ADB)"`
     - Paket lainnya → memuat label aplikasi installer via `PackageManager` (mis. toko pihak ketiga / browser / file manager).
4. **Deteksi Izin Sensitif (`detectDangerousPermissions`):**
   - Memeriksa `pkg.requestedPermissions` terhadap `PermissionCatalog.isMonitored(perm)`.
   - **Deteksi Berbasis Komponen:** Karena `BIND_ACCESSIBILITY_SERVICE` dan `BIND_DEVICE_ADMIN` dideklarasikan pada atribut `android:permission` di tag `<service>` atau `<receiver>` (bukan selalu di `<uses-permission>`), mesin melakukan query tambahan dengan flag `GET_SERVICES | GET_RECEIVERS` untuk memeriksa `service.permission` dan `receiver.permission`.
   - Hasil deduplikasi dengan `LinkedHashSet` lalu diurutkan berdasarkan prioritas urutan di `PermissionCatalog` (izin kritis di atas).
5. **Pengurutan Daftar Hasil:**
   - Diurutkan pertama berdasarkan `RiskLevel.ordinal()` (`HIGH` → `MEDIUM` → `LOW`).
   - Dalam tingkat risiko yang sama, diurutkan secara alfabetis (`appName`, *case-insensitive*).

### B. Matriks Algoritma Evaluasi Risiko (`evaluateRisk`)

Evaluasi membagi izin terdeteksi menjadi dua kelompok: **Izin Kritis** (`critical`) dan **Izin Sensitif Biasa** (`regular`). Evaluasi dilakukan berurutan (*if–else if*):

| Prioritas | Sumber Instalasi | Kondisi Izin | Tingkat Risiko | Penjelasan / Pola yang Dideteksi |
| :---: | --- | --- | :---: | --- |
| 1 | **Sideloaded** | `critical.size() >= 1` | **HIGH (Tinggi)** | Pola umum malware: sumber tidak resmi (tanpa pemeriksaan Play Protect) + izin kritis. |
| 2 | **Google Play Store** | `critical.size() >= 3` | **HIGH (Tinggi)** | Jumlah izin kritis yang tidak wajar meskipun berasal dari Play Store. |
| 3 | **Sideloaded** | `critical.size() == 0` | **MEDIUM (Sedang)** | Sumber instalasi tidak resmi sehingga keaslian tidak dapat dipastikan (meski tanpa izin kritis). |
| 4 | **Google Play Store** | `1 <= critical.size() <= 2` | **MEDIUM (Sedang)** | Aplikasi resmi namun meminta 1–2 izin kritis; perlu verifikasi kesesuaian fungsi. |
| 5 | **Google Play Store** | `critical.size() == 0` dan `regular.size() >= 3` | **MEDIUM (Sedang)** | Meminta banyak izin sensitif biasa sekaligus (≥ 3). |
| 6 | **Google Play Store** | `critical.size() == 0` dan `regular.size() <= 2` | **LOW (Aman)** | Sumber resmi dengan permintaan izin dalam batas wajar. |

### C. Kalkulasi Hash SHA-256 Streaming (`calculateSha256`)
- Membaca file APK dari `applicationInfo.sourceDir` menggunakan `FileInputStream` dengan buffer tetap **8 KB (`new byte[8192]`)** sehingga hemat RAM meskipun ukuran APK ratusan MB.
- Menggunakan `MessageDigest.getInstance("SHA-256")` dan menghasilkan string heksadesimal huruf kecil 64 karakter (`%02x`).
- Hasil disimpan kembali ke `ScanCacheRepository.updateSha256(...)` agar tidak perlu dihitung ulang dalam sesi yang sama.

---

## 7. Katalog 12 Izin Sensitif Android

Didefinisikan dalam `com.security.aegisscan.data.scanner.PermissionCatalog`:

### Izin Kritis (6 Izin)

| No | Konstanta Android | Label UI | Cara Deteksi | Deskripsi Bahaya |
| :---: | --- | --- | --- | --- |
| 1 | `android.permission.READ_SMS` | Membaca SMS | `requestedPermissions` | Membaca seluruh isi SMS, termasuk kode OTP dan pesan bank. Sering disalahgunakan mencuri OTP. |
| 2 | `android.permission.RECEIVE_SMS` | Menerima SMS | `requestedPermissions` | Mencegat SMS masuk sebelum dilihat pengguna, termasuk kode verifikasi (OTP). |
| 3 | `android.permission.BIND_ACCESSIBILITY_SERVICE` | Layanan Aksesibilitas | `requestedPermissions` + `<service>` | Membaca isi layar, mencatat ketikan (*keylogging*), dan mengontrol aplikasi lain. Izin favorit malware perbankan. |
| 4 | `android.permission.SYSTEM_ALERT_WINDOW` | Tampil di Atas Aplikasi Lain | `requestedPermissions` | Menampilkan jendela di atas aplikasi lain untuk membuat halaman login palsu (*overlay attack*). |
| 5 | `android.permission.REQUEST_INSTALL_PACKAGES` | Memasang Aplikasi Lain | `requestedPermissions` | Meminta pemasangan APK lain (berpotensi *dropper* malware tambahan). |
| 6 | `android.permission.BIND_DEVICE_ADMIN` | Administrator Perangkat | `requestedPermissions` + `<receiver>` | Mengunci layar, menghapus data, dan menyulitkan proses *uninstall*. Sering dipakai *ransomware*. |

### Izin Sensitif Biasa (6 Izin)

| No | Konstanta Android | Label UI | Deskripsi Bahaya |
| :---: | --- | --- | --- |
| 7 | `android.permission.SEND_SMS` | Mengirim SMS | Mengirim SMS tanpa sepengetahuan pengguna (misalnya ke nomor premium yang menguras pulsa). |
| 8 | `android.permission.READ_CALL_LOG` | Membaca Riwayat Panggilan | Melihat daftar siapa saja yang ditelepon atau menelepon pengguna. |
| 9 | `android.permission.READ_CONTACTS` | Membaca Kontak | Membaca seluruh daftar kontak (berpotensi untuk spam atau penipuan). |
| 10 | `android.permission.RECORD_AUDIO` | Merekam Suara (Mikrofon) | Merekam suara sekitar termasuk percakapan pribadi. |
| 11 | `android.permission.CAMERA` | Mengakses Kamera | Mengambil foto atau video menggunakan kamera perangkat. |
| 12 | `android.permission.ACCESS_FINE_LOCATION` | Lokasi Akurat (GPS) | Melacak posisi pengguna secara akurat dan terus-menerus. |

---

## 8. Integrasi VirusTotal API v3

### Konfigurasi HTTP Client (`RetrofitClient` & `VirusTotalApi`)
- **Base URL:** `https://www.virustotal.com/`
- **Endpoint:** `GET /api/v3/files/{hash}`
- **Header Autentikasi:** `x-apikey: <API_KEY>`
- **Timeout:** `connectTimeout = 20 detik`, `readTimeout = 30 detik`.
- **Keamanan Logging:** `HttpLoggingInterceptor` di-set ke level `BASIC` dengan `logging.redactHeader("x-apikey")` sehingga API key tidak tercetak di Logcat.

### Parsing Respons (`VirusTotalResponse`)
Mengambil objek `data.attributes.last_analysis_stats`:
- `malicious` (jumlah vendor mendeteksi berbahaya)
- `suspicious` (jumlah vendor menandai mencurigakan)
- `undetected` (tidak terdeteksi)
- `harmless` (aman)
- `getTotalVendors()` = `malicious + suspicious + undetected + harmless`

### Penanganan Status & Error (`ScannerViewModel.checkVirusTotal` & `AppDetailActivity`)

| Kondisi / Kode HTTP | State `VirusTotalState` | Tampilan UI di `AppDetailActivity` |
| --- | --- | --- |
| `200 OK` (`malicious > 0`) | `RESULT` | Kartu Merah — *"PERINGATAN: X/Y Vendor mendeteksi BERBAHAYA"* + saran segera *uninstall* + tombol buka web VT. |
| `200 OK` (`suspicious > 0`) | `RESULT` | Kartu Kuning/Oranye — *"X/Y Vendor menandai MENCURIGAKAN"* + tombol buka web VT. |
| `200 OK` (`malicious == 0 && suspicious == 0`) | `RESULT` | Kartu Hijau — *"0/Y Vendor mendeteksi berbahaya"* + tombol buka web VT. |
| `404 Not Found` | `NOT_FOUND` | Kartu Kuning/Oranye — *"Belum Terdaftar di VirusTotal"* (hash belum pernah dianalisis). |
| `401 Unauthorized` | `ERROR` | Kartu Merah — *"API Key tidak valid. Periksa kembali di Pengaturan."* |
| `403 Forbidden` | `ERROR` | Kartu Merah — *"Akses ditolak oleh VirusTotal (HTTP 403)."* |
| `429 Too Many Requests` | `ERROR` | Kartu Merah — *"Kuota gratis VirusTotal habis (maks. 4 permintaan/menit & 500/hari). Coba lagi nanti."* |
| `IOException` (Network) | `ERROR` | Kartu Merah — *"Tidak dapat terhubung ke VirusTotal. Periksa koneksi internet Anda."* |
| Error lainnya | `ERROR` | Kartu Merah — Pesan kode HTTP atau pesan *exception*. |

---

## 9. Konfigurasi Manifest, Keamanan & Privasi

### Izin Android (`AndroidManifest.xml`)
- `android.permission.QUERY_ALL_PACKAGES`: Dibutuhkan pada Android 11+ agar aplikasi dapat melihat dan mengaudit seluruh paket pengguna yang terpasang.
- `android.permission.INTERNET`: Hanya digunakan saat pengguna menekan **Cek Hash di VirusTotal**.
- `<queries>`:
  - `android.intent.action.MAIN` (visibilitas aplikasi launcher).
  - `android.intent.action.VIEW` dengan `scheme="https"` (membuka halaman pendaftaran & laporan web VirusTotal di browser).

### Eksposur Komponen
- `MainActivity`: `android:exported="true"` (entry point `LAUNCHER`).
- `AppDetailActivity`: `android:exported="false"`, `parentActivityName=".ui.activities.MainActivity"`.
- `SettingsActivity`: `android:exported="false"`, `parentActivityName=".ui.activities.MainActivity"`.

### ProGuard / R8 (`app/proguard-rules.pro`)
- Mempertahankan kelas model `com.security.aegisscan.data.model.**` serta atribut `Signature`, `*Annotation*`, `InnerClasses`, dan `EnclosingMethod` agar serialisasi/deserialisasi Gson tetap bekerja saat *release minification* aktif.
- Mempertahankan interface `retrofit2.Call` dan `retrofit2.Response`.

### Privasi & Penyimpanan Lokal
- `android:allowBackup="false"` mencegah data aplikasi (termasuk API key di `SharedPreferences`) ikut dicadangkan ke Google Drive atau ADB backup.
- `SettingsManager` menyimpan API Key pada file `SharedPreferences` bernama `aegisscan_settings` (`Context.MODE_PRIVATE`).

---

## 10. Desain UI/UX & Sistem Tema (Light / Dark Mode)

Menggunakan `Theme.Material3.DayNight.NoActionBar` (`Theme.AegisScan`) yang otomatis menyesuaikan tema sistem (Light / Dark) dengan palet bernuansa **Cyber Security (Slate + Emerald)**.

| Token Warna | Light Mode (`values/colors.xml`) | Dark Mode (`values-night/colors.xml`) | Penggunaan |
| --- | --- | --- | --- |
| `color_bg` | `#F1F5F9` | `#0F172A` | Latar belakang utama & status bar |
| `color_surface` | `#FFFFFF` | `#1E293B` | Permukaan kartu (`MaterialCardView`) |
| `color_surface_variant` | `#E2E8F0` | `#273449` | Permukaan varian |
| `color_text_primary` | `#0F172A` | `#E2E8F0` | Teks judul & konten utama |
| `color_text_secondary` | `#475569` | `#94A3B8` | Teks label & subjudul |
| `color_primary` | `#059669` | `#10B981` | Warna aksen utama (Emerald) & tombol |
| `color_secondary` | `#0284C7` | `#38BDF8` | Aksen sekunder (Sky Blue) |
| `color_risk_high` / `bg` | `#DC2626` / `#FEE2E2` | `#F87171` / `#5F1A1A` | Badge, peringatan, dan kartu Risiko Tinggi |
| `color_risk_medium` / `bg` | `#B45309` / `#FEF3C7` | `#F59E0B` / `#5B3A06` | Badge Sideloaded, Risiko Sedang, Disclaimer |
| `color_risk_low` / `bg` | `#059669` / `#D1FAE5` | `#10B981` / `#064E3B` | Badge Play Store & Risiko Aman |
| **Summary Card Gradient** | `#0F172A` → `#1E293B` → `#064E3B` | *(Tetap gelap untuk kontras tinggi)* | Kartu Ringkasan Keamanan di Dashboard |

---

## 11. Pengujian (Unit Testing & UI Testing)

### A. Unit Testing (JUnit 4)
Unit test lokal berada di `app/src/test/java/com/security/aegisscan/AppScannerEngineTest.java` menggunakan **JUnit 4**, memverifikasi seluruh cabang logika `AppScannerEngine.evaluateRisk(...)`:

| No | Nama Test | Input | Ekspektasi |
| :---: | --- | --- | --- |
| 1 | `sideloadedWithOneCriticalPermission_isHighRisk` | Sideloaded + 1 izin kritis (`READ_SMS`) | `RiskLevel.HIGH`, `reasons` tidak kosong |
| 2 | `playStoreWithThreeCriticalPermissions_isHighRisk` | Play Store + 3 izin kritis (`READ_SMS`, `BIND_ACCESSIBILITY_SERVICE`, `SYSTEM_ALERT_WINDOW`) | `RiskLevel.HIGH` |
| 3 | `sideloadedWithoutCriticalPermission_isMediumRisk` | Sideloaded + 1 izin biasa (`CAMERA`) | `RiskLevel.MEDIUM` |
| 4 | `playStoreWithThreeRegularPermissions_isMediumRisk` | Play Store + 3 izin biasa (`CAMERA`, `RECORD_AUDIO`, `ACCESS_FINE_LOCATION`) | `RiskLevel.MEDIUM` |
| 5 | `playStoreWithNormalPermissions_isLowRisk` | Play Store + 1 izin biasa (`CAMERA`) | `RiskLevel.LOW` |

### B. UI Testing (Espresso Instrumented Tests)
Suite UI testing berada di `app/src/androidTest/java/com/security/aegisscan/` menggunakan **AndroidJUnit4** dan **Espresso (`3.6.1`)** dengan skenario deterministik (tanpa ketergantungan jaringan / VirusTotal):

| No | Kelas Test | Nama Skenario | Cakupan Pengujian |
| :---: | --- | --- | --- |
| 1 | `MainActivityUiTest` | `dashboard_displaysSummaryCardAndCoreControls` | Memverifikasi kartu statistik (`tvStatTotal`, `tvStatHigh`, `tvStatMedium`, `tvStatSideloaded`), tombol `btnStartScan`, kolom `etSearch`, dan `chipGroupFilter` tampil di layar. |
| 2 | `MainActivityUiTest` | `dashboard_filterChips_canBeSelected` | Memverifikasi klik berurutan pada chip **Tinggi**, **Sedang**, **Sideloaded**, lalu kembali ke **Semua** serta perubahan status `isChecked()` seleksi tunggal. |
| 3 | `MainActivityUiTest` | `dashboard_searchInput_acceptsAndDisplaysText` | Memverifikasi input teks (`"chrome"`) pada `etSearch` + `closeSoftKeyboard()` ditampilkan sesuai ketikan. |
| 4 | `MainActivityUiTest` | `dashboard_menuSettings_opensSettingsActivity` | Memverifikasi klik ikon menu pengaturan (`action_settings`) di toolbar membuka `SettingsActivity` dengan kolom API Key dan tombol Simpan tampil. |
| 5 | `SettingsAndDetailUiTest` | `settings_saveAndClearApiKey_updatesPreferences` | Memverifikasi penyimpanan dummy API key dan pengosongannya melalui `SettingsActivity` langsung memperbarui `SettingsManager`, dengan pembersihan di `@After`. |
| 6 | `SettingsAndDetailUiTest` | `appDetail_withCachedApp_displaysRiskAndPermissions` | Memasukkan `ScannedApp` dummy (sideloaded + `READ_SMS` + `RiskLevel.HIGH`) ke `ScanCacheRepository`, meluncurkan `AppDetailActivity` via Explicit `Intent`, dan memverifikasi nama aplikasi, package name, badge risiko/installer, alasan risiko, daftar izin sensitif, hash SHA-256, serta tombol aksi cepat (menggunakan helper `EspressoTestActions.nestedScrollTo()` untuk `NestedScrollView`). |

Perintah menjalankan UI test pada perangkat atau emulator Android yang terhubung:

```powershell
# Membangun APK instrumented test (tanpa perangkat)
.\gradlew.bat assembleDebugAndroidTest

# Menjalankan seluruh UI test Espresso pada emulator/perangkat terhubung
.\gradlew.bat connectedDebugAndroidTest
```

---

## 12. Panduan Build & Instalasi

### Prasyarat
- **JDK 17**
- **Android SDK** dengan platform **API 35** (dikonfigurasi pada `local.properties`)
- Perangkat Android atau Emulator dengan **Android 7.0 (API 24) atau lebih baru**

### Perintah Gradle (Windows PowerShell / CMD)

```powershell
# Menjalankan unit test
.\gradlew.bat testDebugUnitTest

# Membangun APK UI test (Espresso)
.\gradlew.bat assembleDebugAndroidTest

# Menjalankan UI test Espresso pada emulator/perangkat terhubung
.\gradlew.bat connectedDebugAndroidTest

# Membangun APK Debug
.\gradlew.bat assembleDebug

# Membangun APK Release (ter-minify dengan R8/ProGuard)
.\gradlew.bat assembleRelease

# Memasang langsung ke perangkat/emulator terhubung
.\gradlew.bat installDebug
```

> Build APK debug siap uji juga tersedia pada `dist/app-debug.apk`.

---

## 13. Batasan Saat Ini & Potensi Pengembangan

Beberapa catatan teknis dari implementasi versi `1.0.0` saat ini untuk referensi pengembangan lanjutan:

1. **Penyimpanan API Key:** `SettingsManager` saat ini menggunakan `SharedPreferences` standar (`MODE_PRIVATE`). Untuk keamanan ekstra pada perangkat yang di-*root*, dapat ditingkatkan menggunakan Android Keystore / `EncryptedSharedPreferences`.
2. **Cache In-Memory:** `ScanCacheRepository` bersifat sementara di memori (hilang saat aplikasi dihentikan penuh oleh OS). Menambahkan persistensi lokal (mis. Room Database) memungkinkan riwayat pemindaian dan perbandingan perubahan izin antar waktu.
3. **Efisiensi RecyclerView:** `AppListAdapter.submitList(...)` masih menggunakan `notifyDataSetChanged()`. Menggantinya dengan `ListAdapter` + `DiffUtil` akan membuat animasi filter dan pencarian lebih halus.
4. **Dukungan Split APK & Informasi Tambahan:** Kalkulasi SHA-256 saat ini hanya menghitung `applicationInfo.sourceDir` (base APK), belum mencakup `splitSourceDirs`, informasi tanda tangan sertifikat (*APK Signing Certificate SHA-256*), atau status izin yang benar-benar diberikan (*runtime granted* vs *requested*).
5. **Ekspor Laporan:** Belum tersedia fitur ekspor hasil audit (JSON/CSV/PDF) untuk kebutuhan pelaporan keamanan.
6. **Penanganan Perubahan Aplikasi:** Setelah pengguna menghapus (*uninstall*) aplikasi dari halaman Pengaturan Android, pengguna perlu menekan **Pindai Ulang** di Dashboard untuk menyegarkan daftar.
