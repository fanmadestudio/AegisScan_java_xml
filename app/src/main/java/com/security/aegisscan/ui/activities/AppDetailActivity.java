package com.security.aegisscan.ui.activities;

import android.content.ActivityNotFoundException;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.provider.Settings;
import android.util.Log;
import android.view.LayoutInflater;
import android.view.View;
import android.widget.Toast;

import androidx.annotation.Nullable;
import androidx.appcompat.app.AppCompatActivity;
import androidx.core.content.ContextCompat;
import androidx.lifecycle.Observer;
import androidx.lifecycle.ViewModelProvider;

import com.google.android.material.dialog.MaterialAlertDialogBuilder;
import com.google.android.material.snackbar.Snackbar;
import com.security.aegisscan.R;
import com.security.aegisscan.data.local.ScanCacheRepository;
import com.security.aegisscan.data.local.SettingsManager;
import com.security.aegisscan.data.model.PermissionStatus;
import com.security.aegisscan.data.model.RiskLevel;
import com.security.aegisscan.data.model.ScannedApp;
import com.security.aegisscan.data.model.VirusTotalResponse;
import com.security.aegisscan.databinding.ActivityAppDetailBinding;
import com.security.aegisscan.databinding.ItemPermissionDetailBinding;
import com.security.aegisscan.ui.adapter.AppListAdapter;
import com.security.aegisscan.ui.viewmodel.ScannerViewModel;

import java.util.List;

/**
 * Halaman Detail Aplikasi v1.2.0: informasi paket, badge OEM/Whitelist/Tersembunyi, alasan risiko,
 * daftar izin sensitif (Aktif vs Belum Aktif), SHA-256 + VirusTotal, Whitelist toggle,
 * pintasan Aksesibilitas, dan Pengaturan Aplikasi / Uninstall.
 */
public class AppDetailActivity extends AppCompatActivity {

    public static final String TAG_INTENT = "AegisScan.Intent";
    public static final String EXTRA_PACKAGE_NAME = "com.security.aegisscan.extra.PACKAGE_NAME";

    private ActivityAppDetailBinding binding;
    private ScannerViewModel viewModel;
    private SettingsManager settingsManager;
    @Nullable
    private ScannedApp currentApp;
    @Nullable
    private String currentSha256;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        binding = ActivityAppDetailBinding.inflate(getLayoutInflater());
        setContentView(binding.getRoot());

        binding.toolbar.setNavigationOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                finish();
            }
        });

        settingsManager = new SettingsManager(this);
        viewModel = new ViewModelProvider(this).get(ScannerViewModel.class);

        String packageName = getIntent().getStringExtra(EXTRA_PACKAGE_NAME);
        currentApp = ScanCacheRepository.getInstance().findByPackageName(packageName);

        if (currentApp == null) {
            Toast.makeText(this, "Data aplikasi tidak ditemukan. Silakan pindai ulang.", Toast.LENGTH_SHORT).show();
            finish();
            return;
        }

        currentApp.setWhitelisted(settingsManager.isWhitelisted(currentApp.getPackageName()));

        bindAppHeader(currentApp);
        bindRiskReasons(currentApp);
        bindPermissions(currentApp);
        setupActions(currentApp);
        observeStates();

        viewModel.loadSha256(currentApp);
    }

    private void bindAppHeader(ScannedApp app) {
        if (app.getIcon() != null) {
            binding.ivDetailIcon.setImageDrawable(app.getIcon());
        } else {
            binding.ivDetailIcon.setImageResource(R.drawable.ic_launcher);
        }

        binding.tvDetailAppName.setText(app.getAppName());
        binding.tvDetailPackage.setText(app.getPackageName());
        binding.tvDetailVersion.setText(app.getVersionName());
        binding.tvDetailInstaller.setText(app.getInstallerName());
        binding.tvDetailApkPath.setText(app.getApkPath());

        AppListAdapter.applyInstallSourceBadge(binding.tvDetailInstallerBadge, app.getInstallSourceType());

        RiskLevel level = app.getRiskLevel();
        if (level == RiskLevel.HIGH) {
            AppListAdapter.applyBadgeStyle(binding.tvDetailRiskBadge, "Risiko " + level.getLabel(),
                    R.color.color_risk_high, R.color.color_risk_high_bg);
        } else if (level == RiskLevel.MEDIUM) {
            AppListAdapter.applyBadgeStyle(binding.tvDetailRiskBadge, "Risiko " + level.getLabel(),
                    R.color.color_risk_medium, R.color.color_risk_medium_bg);
        } else {
            AppListAdapter.applyBadgeStyle(binding.tvDetailRiskBadge, "Risiko " + level.getLabel(),
                    R.color.color_risk_low, R.color.color_risk_low_bg);
        }

        updateWhitelistUi(app.isWhitelisted());

        if (app.isHiddenApp()) {
            binding.tvDetailHiddenBadge.setVisibility(View.VISIBLE);
            AppListAdapter.applyBadgeStyle(binding.tvDetailHiddenBadge, "Tersembunyi",
                    R.color.color_risk_high, R.color.color_risk_high_bg);
        } else {
            binding.tvDetailHiddenBadge.setVisibility(View.GONE);
        }
    }

    private void updateWhitelistUi(boolean whitelisted) {
        if (whitelisted) {
            binding.tvDetailWhitelistBadge.setVisibility(View.VISIBLE);
            AppListAdapter.applyBadgeStyle(binding.tvDetailWhitelistBadge, "Whitelist",
                    R.color.color_badge_info, R.color.color_badge_info_bg);
            binding.btnToggleWhitelist.setText(R.string.btn_remove_whitelist);
        } else {
            binding.tvDetailWhitelistBadge.setVisibility(View.GONE);
            binding.btnToggleWhitelist.setText(R.string.btn_add_whitelist);
        }
    }

    private void bindRiskReasons(ScannedApp app) {
        RiskLevel level = app.getRiskLevel();
        int bgColor;
        int titleColor;
        String titleText;

        if (level == RiskLevel.HIGH) {
            bgColor = ContextCompat.getColor(this, R.color.color_risk_high_bg);
            titleColor = ContextCompat.getColor(this, R.color.color_risk_high);
            titleText = "Mengapa aplikasi ini berisiko TINGGI?";
        } else if (level == RiskLevel.MEDIUM) {
            bgColor = ContextCompat.getColor(this, R.color.color_risk_medium_bg);
            titleColor = ContextCompat.getColor(this, R.color.color_risk_medium);
            titleText = "Mengapa aplikasi ini berisiko SEDANG?";
        } else {
            bgColor = ContextCompat.getColor(this, R.color.color_risk_low_bg);
            titleColor = ContextCompat.getColor(this, R.color.color_risk_low);
            titleText = "Penilaian: Aman";
        }

        binding.cardRiskReasons.setCardBackgroundColor(bgColor);
        binding.tvRiskReasonTitle.setTextColor(titleColor);
        binding.tvRiskReasonTitle.setText(titleText);

        StringBuilder sb = new StringBuilder();
        List<String> reasons = app.getRiskReasons();
        for (int i = 0; i < reasons.size(); i++) {
            if (i > 0) {
                sb.append("\n\n");
            }
            sb.append("•  ").append(reasons.get(i));
        }
        binding.tvRiskReasonsBody.setText(sb.toString());
    }

    private void bindPermissions(ScannedApp app) {
        List<PermissionStatus> statuses = app.getPermissionStatuses();
        binding.tvPermissionsHeading.setText("Izin Sensitif (" + statuses.size() + ")");
        binding.containerPermissions.removeAllViews();

        if (statuses.isEmpty()) {
            binding.tvNoPermissions.setVisibility(View.VISIBLE);
            return;
        }
        binding.tvNoPermissions.setVisibility(View.GONE);

        LayoutInflater inflater = LayoutInflater.from(this);
        for (int i = 0; i < statuses.size(); i++) {
            PermissionStatus status = statuses.get(i);
            ItemPermissionDetailBinding itemBinding =
                    ItemPermissionDetailBinding.inflate(inflater, binding.containerPermissions, false);

            itemBinding.tvPermLabel.setText(status.getLabel());
            if (status.isGranted()) {
                AppListAdapter.applyBadgeStyle(
                        itemBinding.tvPermGrantStatus,
                        "AKTIF",
                        status.isCritical() ? R.color.color_risk_high : R.color.color_risk_medium,
                        status.isCritical() ? R.color.color_risk_high_bg : R.color.color_risk_medium_bg
                );
            } else {
                AppListAdapter.applyBadgeStyle(
                        itemBinding.tvPermGrantStatus,
                        "BELUM AKTIF",
                        R.color.color_badge_neutral,
                        R.color.color_badge_neutral_bg
                );
            }
            itemBinding.tvPermCriticalTag.setVisibility(status.isCritical() ? View.VISIBLE : View.GONE);
            itemBinding.tvPermCode.setText(status.getShortCode());
            itemBinding.tvPermDescription.setText(status.getDescription());
            itemBinding.dividerPerm.setVisibility(i == statuses.size() - 1 ? View.GONE : View.VISIBLE);

            binding.containerPermissions.addView(itemBinding.getRoot());
        }
    }

    private void setupActions(final ScannedApp app) {
        binding.btnCopyHash.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (currentSha256 == null || currentSha256.isEmpty()) {
                    return;
                }
                ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
                if (cm != null) {
                    cm.setPrimaryClip(ClipData.newPlainText("SHA-256", currentSha256));
                    Snackbar.make(binding.getRoot(), R.string.msg_hash_copied, Snackbar.LENGTH_SHORT).show();
                }
            }
        });

        binding.btnCheckVirusTotal.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (currentSha256 == null || currentSha256.isEmpty()) {
                    return;
                }
                if (!settingsManager.hasApiKey()) {
                    showMissingApiKeyDialog();
                    return;
                }
                viewModel.checkVirusTotal(currentSha256, settingsManager.getApiKey());
            }
        });

        binding.btnOpenVtWeb.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (currentSha256 != null && !currentSha256.isEmpty()) {
                    openUrl("https://www.virustotal.com/gui/file/" + currentSha256);
                }
            }
        });

        binding.btnToggleWhitelist.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                boolean nowWhitelisted = settingsManager.toggleWhitelist(app.getPackageName());
                app.setWhitelisted(nowWhitelisted);
                ScanCacheRepository.getInstance().updateWhitelistState(app.getPackageName(), nowWhitelisted);
                updateWhitelistUi(nowWhitelisted);
                int msgRes = nowWhitelisted ? R.string.msg_whitelist_added : R.string.msg_whitelist_removed;
                Snackbar.make(binding.getRoot(), msgRes, Snackbar.LENGTH_SHORT).show();
            }
        });

        if (app.hasAccessibilityPermission()) {
            binding.btnOpenAccessibilitySettings.setVisibility(View.VISIBLE);
            binding.btnOpenAccessibilitySettings.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    Log.i(TAG_INTENT, "Meluncurkan Implicit Intent ACTION_ACCESSIBILITY_SETTINGS untuk "
                            + app.getPackageName());
                    Intent intent = new Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS);
                    intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                    try {
                        startActivity(intent);
                    } catch (ActivityNotFoundException e) {
                        Toast.makeText(AppDetailActivity.this,
                                "Tidak dapat membuka pengaturan aksesibilitas.", Toast.LENGTH_SHORT).show();
                    }
                }
            });
        } else {
            binding.btnOpenAccessibilitySettings.setVisibility(View.GONE);
        }

        binding.btnOpenAppSettings.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                Log.i(TAG_INTENT, "Meluncurkan Implicit Intent ACTION_APPLICATION_DETAILS_SETTINGS untuk "
                        + app.getPackageName());
                Intent intent = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS);
                intent.setData(Uri.fromParts("package", app.getPackageName(), null));
                intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                try {
                    startActivity(intent);
                } catch (ActivityNotFoundException e) {
                    Toast.makeText(AppDetailActivity.this,
                            "Tidak dapat membuka pengaturan aplikasi.", Toast.LENGTH_SHORT).show();
                }
            }
        });
    }

    private void observeStates() {
        viewModel.getHashState().observe(this, new Observer<ScannerViewModel.HashState>() {
            @Override
            public void onChanged(ScannerViewModel.HashState state) {
                if (state.status == ScannerViewModel.HashState.Status.LOADING) {
                    binding.tvSha256.setText(R.string.msg_calculating_hash);
                    binding.btnCopyHash.setEnabled(false);
                    binding.btnCheckVirusTotal.setEnabled(false);
                } else if (state.status == ScannerViewModel.HashState.Status.SUCCESS && state.sha256 != null) {
                    currentSha256 = state.sha256;
                    binding.tvSha256.setText(state.sha256);
                    binding.btnCopyHash.setEnabled(true);
                    binding.btnCheckVirusTotal.setEnabled(true);
                } else {
                    currentSha256 = null;
                    binding.tvSha256.setText(state.errorMessage != null
                            ? state.errorMessage : "Gagal menghitung hash APK.");
                    binding.btnCopyHash.setEnabled(false);
                    binding.btnCheckVirusTotal.setEnabled(false);
                }
            }
        });

        viewModel.getVirusTotalState().observe(this, new Observer<ScannerViewModel.VirusTotalState>() {
            @Override
            public void onChanged(ScannerViewModel.VirusTotalState state) {
                if (state.status == ScannerViewModel.VirusTotalState.Status.IDLE) {
                    binding.progressVirusTotal.setVisibility(View.GONE);
                    binding.cardVtResult.setVisibility(View.GONE);
                    binding.btnCheckVirusTotal.setEnabled(currentSha256 != null);
                } else if (state.status == ScannerViewModel.VirusTotalState.Status.LOADING) {
                    binding.progressVirusTotal.setVisibility(View.VISIBLE);
                    binding.cardVtResult.setVisibility(View.GONE);
                    binding.btnCheckVirusTotal.setEnabled(false);
                } else if (state.status == ScannerViewModel.VirusTotalState.Status.RESULT && state.stats != null) {
                    binding.progressVirusTotal.setVisibility(View.GONE);
                    binding.btnCheckVirusTotal.setEnabled(true);
                    renderVirusTotalResult(state.stats);
                } else if (state.status == ScannerViewModel.VirusTotalState.Status.NOT_FOUND) {
                    binding.progressVirusTotal.setVisibility(View.GONE);
                    binding.btnCheckVirusTotal.setEnabled(true);
                    binding.cardVtResult.setVisibility(View.VISIBLE);
                    binding.cardVtResult.setCardBackgroundColor(
                            ContextCompat.getColor(AppDetailActivity.this, R.color.color_risk_medium_bg));
                    binding.tvVtHeadline.setTextColor(
                            ContextCompat.getColor(AppDetailActivity.this, R.color.color_risk_medium));
                    binding.tvVtHeadline.setText("Belum Terdaftar di VirusTotal");
                    binding.tvVtDetails.setText(
                            "Hash APK ini belum pernah dianalisis di VirusTotal. Umum terjadi pada aplikasi kecil/pribadi dan belum tentu berbahaya.");
                    binding.btnOpenVtWeb.setVisibility(View.GONE);
                } else {
                    binding.progressVirusTotal.setVisibility(View.GONE);
                    binding.btnCheckVirusTotal.setEnabled(true);
                    binding.cardVtResult.setVisibility(View.VISIBLE);
                    binding.cardVtResult.setCardBackgroundColor(
                            ContextCompat.getColor(AppDetailActivity.this, R.color.color_risk_high_bg));
                    binding.tvVtHeadline.setTextColor(
                            ContextCompat.getColor(AppDetailActivity.this, R.color.color_risk_high));
                    binding.tvVtHeadline.setText("Gagal Memeriksa VirusTotal");
                    binding.tvVtDetails.setText(state.message != null ? state.message : "Terjadi kesalahan.");
                    binding.btnOpenVtWeb.setVisibility(View.GONE);
                }
            }
        });
    }

    private void renderVirusTotalResult(VirusTotalResponse.LastAnalysisStats stats) {
        int malicious = stats.getMalicious();
        int suspicious = stats.getSuspicious();
        int total = stats.getTotalVendors();

        int bgRes;
        int textRes;
        String headline;

        if (malicious > 0) {
            bgRes = R.color.color_risk_high_bg;
            textRes = R.color.color_risk_high;
            headline = "PERINGATAN: " + malicious + "/" + total + " Vendor mendeteksi BERBAHAYA";
        } else if (suspicious > 0) {
            bgRes = R.color.color_risk_medium_bg;
            textRes = R.color.color_risk_medium;
            headline = suspicious + "/" + total + " Vendor menandai MENCURIGAKAN";
        } else {
            bgRes = R.color.color_risk_low_bg;
            textRes = R.color.color_risk_low;
            headline = "0/" + total + " Vendor mendeteksi berbahaya";
        }

        String details = "Berbahaya: " + malicious
                + " • Mencurigakan: " + suspicious
                + " • Tidak terdeteksi: " + stats.getUndetected()
                + " • Aman: " + stats.getHarmless();
        if (malicious > 0) {
            details += "\n\nSangat disarankan untuk segera menghapus (uninstall) aplikasi ini.";
        }

        binding.cardVtResult.setVisibility(View.VISIBLE);
        binding.cardVtResult.setCardBackgroundColor(ContextCompat.getColor(this, bgRes));
        binding.tvVtHeadline.setTextColor(ContextCompat.getColor(this, textRes));
        binding.tvVtHeadline.setText(headline);
        binding.tvVtDetails.setText(details);
        binding.btnOpenVtWeb.setVisibility(View.VISIBLE);
    }

    private void showMissingApiKeyDialog() {
        new MaterialAlertDialogBuilder(this)
                .setTitle("API Key VirusTotal Belum Diisi")
                .setMessage("Untuk mengecek hash di VirusTotal, masukkan API Key gratis Anda terlebih dahulu di halaman Pengaturan.")
                .setPositiveButton("Buka Pengaturan", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        Log.i(TAG_INTENT, "Meluncurkan Explicit Intent ke SettingsActivity dari dialog API Key");
                        startActivity(new Intent(AppDetailActivity.this, SettingsActivity.class));
                    }
                })
                .setNegativeButton("Batal", null)
                .show();
    }

    private void openUrl(String url) {
        Log.i(TAG_INTENT, "Meluncurkan Implicit Intent ACTION_VIEW untuk laporan VirusTotal");
        Intent intent = new Intent(Intent.ACTION_VIEW, Uri.parse(url));
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        try {
            startActivity(intent);
        } catch (ActivityNotFoundException e) {
            Toast.makeText(this, "Tidak ada browser terpasang.", Toast.LENGTH_SHORT).show();
        }
    }
}
