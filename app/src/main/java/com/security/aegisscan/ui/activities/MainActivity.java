package com.security.aegisscan.ui.activities;

import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.os.Bundle;
import android.provider.Settings;
import android.text.Editable;
import android.text.TextWatcher;
import android.util.Log;
import android.view.LayoutInflater;
import android.view.MenuItem;
import android.view.View;
import android.widget.Toast;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;
import androidx.appcompat.app.AppCompatActivity;
import androidx.appcompat.widget.Toolbar;
import androidx.lifecycle.Observer;
import androidx.lifecycle.ViewModelProvider;
import androidx.recyclerview.widget.LinearLayoutManager;

import com.google.android.material.chip.ChipGroup;
import com.security.aegisscan.R;
import com.security.aegisscan.data.model.DeviceSecurityAudit;
import com.security.aegisscan.data.model.ScannedApp;
import com.security.aegisscan.databinding.ActivityMainBinding;
import com.security.aegisscan.databinding.ItemDeviceAuditBinding;
import com.security.aegisscan.ui.adapter.AppListAdapter;
import com.security.aegisscan.ui.viewmodel.ScannerViewModel;

import java.util.List;

/**
 * Activity utama (Dashboard) AegisScan v1.2.0 menggunakan ViewBinding, LiveData, dan RecyclerView.
 */
public class MainActivity extends AppCompatActivity {

    public static final String TAG_INTENT = "AegisScan.Intent";

    private ActivityMainBinding binding;
    private ScannerViewModel viewModel;
    private AppListAdapter adapter;
    private ScannerViewModel.ScanState latestScanState = ScannerViewModel.ScanState.idle();
    private ScannerViewModel.ScanSummary latestSummary = ScannerViewModel.ScanSummary.empty();
    @Nullable
    private DeviceSecurityAudit latestAudit;
    private boolean auditExpanded = false;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        binding = ActivityMainBinding.inflate(getLayoutInflater());
        setContentView(binding.getRoot());

        viewModel = new ViewModelProvider(this).get(ScannerViewModel.class);

        setupToolbar();
        setupRecyclerView();
        setupControls();
        observeViewModel();
    }

    @Override
    protected void onResume() {
        super.onResume();
        viewModel.refreshWhitelistState();
        viewModel.refreshDeviceAudit();
    }

    private void setupToolbar() {
        binding.toolbar.setOnMenuItemClickListener(new Toolbar.OnMenuItemClickListener() {
            @Override
            public boolean onMenuItemClick(MenuItem item) {
                if (item.getItemId() == R.id.action_settings) {
                    Log.i(TAG_INTENT, "Meluncurkan Explicit Intent ke SettingsActivity");
                    startActivity(new Intent(MainActivity.this, SettingsActivity.class));
                    return true;
                }
                return false;
            }
        });
    }

    private void setupRecyclerView() {
        adapter = new AppListAdapter(new AppListAdapter.OnAppClickListener() {
            @Override
            public void onAppClick(@NonNull ScannedApp app) {
                Log.i(TAG_INTENT, "Meluncurkan Explicit Intent ke AppDetailActivity untuk " + app.getPackageName());
                Intent intent = new Intent(MainActivity.this, AppDetailActivity.class);
                intent.putExtra(AppDetailActivity.EXTRA_PACKAGE_NAME, app.getPackageName());
                startActivity(intent);
            }
        });
        binding.rvApps.setLayoutManager(new LinearLayoutManager(this));
        binding.rvApps.setAdapter(adapter);
    }

    private void setupControls() {
        binding.btnStartScan.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                viewModel.startScan();
            }
        });

        binding.btnOpenReport.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                openSecurityReport();
            }
        });

        View.OnClickListener toggleAuditListener = new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                auditExpanded = !auditExpanded;
                binding.containerDeviceAudit.setVisibility(auditExpanded ? View.VISIBLE : View.GONE);
                binding.tvToggleAuditDetails.setText(auditExpanded ? "Tutup ▴" : "Rincian ▾");
            }
        };
        binding.tvToggleAuditDetails.setOnClickListener(toggleAuditListener);
        binding.layoutAuditHeader.setOnClickListener(toggleAuditListener);

        binding.btnAuditLockScreen.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                openSystemSettings(Settings.ACTION_SECURITY_SETTINGS, "Pengaturan Keamanan / Kunci Layar");
            }
        });

        binding.btnAuditDeveloper.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                openSystemSettings(Settings.ACTION_APPLICATION_DEVELOPMENT_SETTINGS, "Opsi Pengembang");
            }
        });

        binding.btnAuditAccessibility.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                openSystemSettings(Settings.ACTION_ACCESSIBILITY_SETTINGS, "Pengaturan Aksesibilitas");
            }
        });

        binding.etSearch.addTextChangedListener(new TextWatcher() {
            @Override
            public void beforeTextChanged(CharSequence s, int start, int count, int after) {
            }

            @Override
            public void onTextChanged(CharSequence s, int start, int before, int count) {
                viewModel.setSearchQuery(s != null ? s.toString() : "");
            }

            @Override
            public void afterTextChanged(Editable s) {
            }
        });

        binding.chipGroupFilter.setOnCheckedStateChangeListener(new ChipGroup.OnCheckedStateChangeListener() {
            @Override
            public void onCheckedChanged(@NonNull ChipGroup group, @NonNull List<Integer> checkedIds) {
                if (checkedIds.isEmpty()) {
                    viewModel.setFilter(ScannerViewModel.AppFilter.ALL);
                    return;
                }
                int id = checkedIds.get(0);
                if (id == R.id.chipHigh) {
                    viewModel.setFilter(ScannerViewModel.AppFilter.HIGH);
                } else if (id == R.id.chipMedium) {
                    viewModel.setFilter(ScannerViewModel.AppFilter.MEDIUM);
                } else if (id == R.id.chipLow) {
                    viewModel.setFilter(ScannerViewModel.AppFilter.LOW);
                } else if (id == R.id.chipSideloaded) {
                    viewModel.setFilter(ScannerViewModel.AppFilter.SIDELOADED);
                } else {
                    viewModel.setFilter(ScannerViewModel.AppFilter.ALL);
                }
            }
        });
    }

    private void openSecurityReport() {
        Intent intent = new Intent(MainActivity.this, SecurityReportActivity.class);
        intent.putExtra(SecurityReportActivity.EXTRA_TOTAL_APPS, latestSummary.total);
        intent.putExtra(SecurityReportActivity.EXTRA_HIGH_RISK_COUNT, latestSummary.high);
        intent.putExtra(SecurityReportActivity.EXTRA_MEDIUM_RISK_COUNT, latestSummary.medium);
        intent.putExtra(SecurityReportActivity.EXTRA_LOW_RISK_COUNT, latestSummary.low);
        intent.putExtra(SecurityReportActivity.EXTRA_SIDELOADED_COUNT, latestSummary.sideloaded);
        intent.putExtra(SecurityReportActivity.EXTRA_HIDDEN_APPS_COUNT, latestSummary.hidden);
        intent.putExtra(SecurityReportActivity.EXTRA_DEVICE_AUDIT_SUMMARY, buildAuditReportSummary());
        intent.putStringArrayListExtra(
                SecurityReportActivity.EXTRA_HIGH_RISK_APP_NAMES,
                latestSummary.highRiskAppNames
        );

        Log.i(TAG_INTENT, "Meluncurkan Explicit Intent ke SecurityReportActivity | total="
                + latestSummary.total + ", high=" + latestSummary.high);
        startActivity(intent);
    }

    @NonNull
    private String buildAuditReportSummary() {
        if (latestAudit == null) {
            return "Audit perangkat belum tersedia.";
        }
        StringBuilder sb = new StringBuilder();
        sb.append(latestAudit.getSummaryText());
        for (DeviceSecurityAudit.CheckItem item : latestAudit.getItems()) {
            sb.append("\n• ").append(item.getTitle())
                    .append(" [").append(item.getStatus().getLabel()).append("]: ")
                    .append(item.getDetail());
        }
        return sb.toString();
    }

    private void openSystemSettings(@NonNull String action, @NonNull String label) {
        Log.i(TAG_INTENT, "Meluncurkan Implicit Intent " + action + " (" + label + ")");
        Intent intent = new Intent(action);
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        try {
            startActivity(intent);
        } catch (ActivityNotFoundException e) {
            try {
                startActivity(new Intent(Settings.ACTION_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK));
            } catch (ActivityNotFoundException ex) {
                Toast.makeText(this, "Tidak dapat membuka " + label + ".", Toast.LENGTH_SHORT).show();
            }
        }
    }

    private void observeViewModel() {
        viewModel.getSummary().observe(this, new Observer<ScannerViewModel.ScanSummary>() {
            @Override
            public void onChanged(ScannerViewModel.ScanSummary summary) {
                latestSummary = summary;
                binding.tvStatTotal.setText(String.valueOf(summary.total));
                binding.tvStatHigh.setText(String.valueOf(summary.high));
                binding.tvStatMedium.setText(String.valueOf(summary.medium));
                binding.tvStatSideloaded.setText(String.valueOf(summary.sideloaded));
            }
        });

        viewModel.getDeviceAudit().observe(this, new Observer<DeviceSecurityAudit>() {
            @Override
            public void onChanged(DeviceSecurityAudit audit) {
                if (audit != null) {
                    latestAudit = audit;
                    renderDeviceAudit(audit);
                }
            }
        });

        viewModel.getScanState().observe(this, new Observer<ScannerViewModel.ScanState>() {
            @Override
            public void onChanged(ScannerViewModel.ScanState state) {
                latestScanState = state;
                if (state.status == ScannerViewModel.ScanState.Status.SCANNING) {
                    binding.btnStartScan.setEnabled(false);
                    binding.btnStartScan.setText("Memindai… " + state.progressPercent + "%");
                    binding.progressScan.setVisibility(View.VISIBLE);
                    binding.progressScan.setProgressCompat(state.progressPercent, true);
                    binding.tvScanStatus.setVisibility(View.VISIBLE);
                    if (state.totalCount == 0) {
                        binding.tvScanStatus.setText("Menyiapkan pemindaian…");
                    } else {
                        binding.tvScanStatus.setText(state.scannedCount + "/" + state.totalCount + " • " + state.currentApp);
                    }
                } else if (state.status == ScannerViewModel.ScanState.Status.COMPLETED) {
                    binding.btnStartScan.setEnabled(true);
                    binding.btnStartScan.setText(R.string.btn_rescan);
                    binding.progressScan.setVisibility(View.GONE);
                    binding.tvScanStatus.setVisibility(View.GONE);
                } else {
                    binding.btnStartScan.setEnabled(true);
                    binding.btnStartScan.setText(R.string.btn_start_scan);
                    binding.progressScan.setVisibility(View.GONE);
                    binding.tvScanStatus.setVisibility(View.GONE);
                }
                updateEmptyState(adapter.getItemCount());
            }
        });

        viewModel.getFilteredApps().observe(this, new Observer<List<ScannedApp>>() {
            @Override
            public void onChanged(List<ScannedApp> apps) {
                adapter.submitList(apps);
                updateEmptyState(apps.size());
            }
        });
    }

    private void renderDeviceAudit(@NonNull DeviceSecurityAudit audit) {
        binding.tvAuditSummary.setText(audit.getSummaryText());

        DeviceSecurityAudit.Status overall = audit.getOverallStatus();
        if (overall == DeviceSecurityAudit.Status.DANGER) {
            AppListAdapter.applyBadgeStyle(binding.tvAuditOverallBadge, overall.getLabel(),
                    R.color.color_risk_high, R.color.color_risk_high_bg);
        } else if (overall == DeviceSecurityAudit.Status.WARNING) {
            AppListAdapter.applyBadgeStyle(binding.tvAuditOverallBadge, overall.getLabel(),
                    R.color.color_risk_medium, R.color.color_risk_medium_bg);
        } else {
            AppListAdapter.applyBadgeStyle(binding.tvAuditOverallBadge, overall.getLabel(),
                    R.color.color_risk_low, R.color.color_risk_low_bg);
        }

        binding.containerDeviceAudit.removeAllViews();
        LayoutInflater inflater = LayoutInflater.from(this);
        for (DeviceSecurityAudit.CheckItem item : audit.getItems()) {
            ItemDeviceAuditBinding itemBinding =
                    ItemDeviceAuditBinding.inflate(inflater, binding.containerDeviceAudit, false);
            itemBinding.tvAuditItemTitle.setText(item.getTitle());
            itemBinding.tvAuditItemDetail.setText(item.getDetail());

            if (item.getStatus() == DeviceSecurityAudit.Status.DANGER) {
                AppListAdapter.applyBadgeStyle(itemBinding.tvAuditItemStatus, item.getStatus().getLabel(),
                        R.color.color_risk_high, R.color.color_risk_high_bg);
            } else if (item.getStatus() == DeviceSecurityAudit.Status.WARNING) {
                AppListAdapter.applyBadgeStyle(itemBinding.tvAuditItemStatus, item.getStatus().getLabel(),
                        R.color.color_risk_medium, R.color.color_risk_medium_bg);
            } else {
                AppListAdapter.applyBadgeStyle(itemBinding.tvAuditItemStatus, item.getStatus().getLabel(),
                        R.color.color_risk_low, R.color.color_risk_low_bg);
            }
            binding.containerDeviceAudit.addView(itemBinding.getRoot());
        }
    }

    private void updateEmptyState(int itemCount) {
        if (itemCount > 0) {
            binding.tvEmptyState.setVisibility(View.GONE);
            binding.rvApps.setVisibility(View.VISIBLE);
            return;
        }
        binding.rvApps.setVisibility(View.GONE);
        binding.tvEmptyState.setVisibility(View.VISIBLE);

        if (latestScanState.status == ScannerViewModel.ScanState.Status.SCANNING) {
            binding.tvEmptyState.setText(R.string.empty_scanning);
        } else if (latestScanState.status == ScannerViewModel.ScanState.Status.IDLE) {
            binding.tvEmptyState.setText(R.string.empty_idle);
        } else if (viewModel.hasActiveFilterOrQuery()) {
            binding.tvEmptyState.setText(R.string.empty_no_match);
        } else {
            binding.tvEmptyState.setText(R.string.empty_no_apps);
        }
    }
}
