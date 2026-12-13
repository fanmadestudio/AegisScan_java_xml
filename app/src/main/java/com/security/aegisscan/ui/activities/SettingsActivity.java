package com.security.aegisscan.ui.activities;

import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.net.Uri;
import android.os.Bundle;
import android.view.View;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;

import com.google.android.material.snackbar.Snackbar;
import com.security.aegisscan.data.local.SettingsManager;
import com.security.aegisscan.databinding.ActivitySettingsBinding;

/**
 * Halaman Pengaturan untuk menyimpan VirusTotal API Key secara lokal (SharedPreferences),
 * panduan mendapatkan API Key gratis, dan disclaimer edukasi keamanan.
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
    }
}
