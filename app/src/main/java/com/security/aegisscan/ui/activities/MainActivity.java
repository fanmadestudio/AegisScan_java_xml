package com.security.aegisscan.ui.activities;

import android.content.Intent;
import android.os.Bundle;
import android.text.Editable;
import android.text.TextWatcher;
import android.view.MenuItem;
import android.view.View;

import androidx.annotation.NonNull;
import androidx.appcompat.app.AppCompatActivity;
import androidx.appcompat.widget.Toolbar;
import androidx.lifecycle.Observer;
import androidx.lifecycle.ViewModelProvider;
import androidx.recyclerview.widget.LinearLayoutManager;

import com.google.android.material.chip.ChipGroup;
import com.security.aegisscan.R;
import com.security.aegisscan.data.model.ScannedApp;
import com.security.aegisscan.databinding.ActivityMainBinding;
import com.security.aegisscan.ui.adapter.AppListAdapter;
import com.security.aegisscan.ui.viewmodel.ScannerViewModel;

import java.util.List;

/**
 * Activity utama (Dashboard) AegisScan menggunakan ViewBinding, LiveData, dan RecyclerView.
 */
public class MainActivity extends AppCompatActivity {

    private ActivityMainBinding binding;
    private ScannerViewModel viewModel;
    private AppListAdapter adapter;
    private ScannerViewModel.ScanState latestScanState = ScannerViewModel.ScanState.idle();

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

    private void setupToolbar() {
        binding.toolbar.setOnMenuItemClickListener(new Toolbar.OnMenuItemClickListener() {
            @Override
            public boolean onMenuItemClick(MenuItem item) {
                if (item.getItemId() == R.id.action_settings) {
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
                } else if (id == R.id.chipSideloaded) {
                    viewModel.setFilter(ScannerViewModel.AppFilter.SIDELOADED);
                } else {
                    viewModel.setFilter(ScannerViewModel.AppFilter.ALL);
                }
            }
        });
    }

    private void observeViewModel() {
        viewModel.getSummary().observe(this, new Observer<ScannerViewModel.ScanSummary>() {
            @Override
            public void onChanged(ScannerViewModel.ScanSummary summary) {
                binding.tvStatTotal.setText(String.valueOf(summary.total));
                binding.tvStatHigh.setText(String.valueOf(summary.high));
                binding.tvStatMedium.setText(String.valueOf(summary.medium));
                binding.tvStatSideloaded.setText(String.valueOf(summary.sideloaded));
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
