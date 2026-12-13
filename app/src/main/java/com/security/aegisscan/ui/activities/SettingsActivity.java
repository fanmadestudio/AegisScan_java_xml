package com.security.aegisscan.ui.activities;

import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.view.LayoutInflater;
import android.view.View;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;

import com.google.android.material.snackbar.Snackbar;
import com.security.aegisscan.R;
import com.security.aegisscan.data.local.ScanCacheRepository;
import com.security.aegisscan.data.local.SettingsManager;
import com.security.aegisscan.data.model.ScannedApp;
import com.security.aegisscan.databinding.ActivitySettingsBinding;
import com.security.aegisscan.databinding.ItemWhitelistAppBinding;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Set;

/**
 * Halaman Pengaturan v1.2.0: VirusTotal API Key, Manajemen Whitelist manual,
 * panduan API Key gratis, dan disclaimer edukasi keamanan.
 */
public class SettingsActivity extends AppCompatActivity {

    private ActivitySettingsBinding binding;
    private SettingsManager settingsManager;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        binding = ActivitySettingsBinding.inflate(getLayoutInflater());
        setContentView(binding.getRoot());

        settingsManager = new SettingsManager(this);

        binding.toolbar.setNavigationOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                finish();
            }
        });

        binding.etApiKey.setText(settingsManager.getApiKey());

        binding.btnSaveApiKey.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                String apiKey = binding.etApiKey.getText() != null
                        ? binding.etApiKey.getText().toString().trim()
                        : "";
                settingsManager.saveApiKey(apiKey);
                String msg = apiKey.isEmpty() ? "API Key dihapus" : "API Key VirusTotal berhasil disimpan";
                Snackbar.make(binding.getRoot(), msg, Snackbar.LENGTH_SHORT).show();
            }
        });

        binding.btnOpenVirusTotal.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                Intent intent = new Intent(Intent.ACTION_VIEW, Uri.parse("https://www.virustotal.com/gui/join-us"));
                intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
                try {
                    startActivity(intent);
                } catch (ActivityNotFoundException e) {
                    Toast.makeText(SettingsActivity.this, "Tidak ada browser terpasang.", Toast.LENGTH_SHORT).show();
                }
            }
        });

        renderWhitelist();
    }

    @Override
    protected void onResume() {
        super.onResume();
        renderWhitelist();
    }

    private void renderWhitelist() {
        Set<String> packages = settingsManager.getWhitelistedPackages();
        binding.containerWhitelist.removeAllViews();

        if (packages.isEmpty()) {
            binding.tvWhitelistEmpty.setVisibility(View.VISIBLE);
            return;
        }

        binding.tvWhitelistEmpty.setVisibility(View.GONE);
        List<String> sorted = new ArrayList<>(packages);
        Collections.sort(sorted);

        LayoutInflater inflater = LayoutInflater.from(this);
        ScanCacheRepository cache = ScanCacheRepository.getInstance();

        for (final String pkgName : sorted) {
            ItemWhitelistAppBinding itemBinding =
                    ItemWhitelistAppBinding.inflate(inflater, binding.containerWhitelist, false);

            ScannedApp cachedApp = cache.findByPackageName(pkgName);
            itemBinding.tvWhitelistAppName.setText(cachedApp != null ? cachedApp.getAppName() : pkgName);
            itemBinding.tvWhitelistPackage.setText(pkgName);
            itemBinding.btnRemoveWhitelistItem.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    settingsManager.removeWhitelistedPackage(pkgName);
                    cache.updateWhitelistState(pkgName, false);
                    renderWhitelist();
                    Snackbar.make(binding.getRoot(), R.string.msg_whitelist_removed, Snackbar.LENGTH_SHORT).show();
                }
            });
            binding.containerWhitelist.addView(itemBinding.getRoot());
        }
    }
}
