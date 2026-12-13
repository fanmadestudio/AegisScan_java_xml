package com.security.aegisscan.ui.activities;

import android.content.ActivityNotFoundException;
import android.content.Intent;
import android.os.Bundle;
import android.util.Log;
import android.view.View;
import android.widget.Toast;

import androidx.appcompat.app.AppCompatActivity;

import com.security.aegisscan.R;
import com.security.aegisscan.data.scanner.DeviceSecurityEvaluator;
import com.security.aegisscan.databinding.ActivitySecurityReportBinding;

import java.util.ArrayList;

/**
 * Halaman Laporan Audit Eksekutif (Multi-Activity) yang menerima 8 data via Explicit Intent
 * dan mendukung pembagian laporan via Implicit Intent (ACTION_SEND).
 */
public class SecurityReportActivity extends AppCompatActivity {

    public static final String TAG_INTENT = "AegisScan.Intent";

    public static final String EXTRA_TOTAL_APPS = "com.security.aegisscan.extra.TOTAL_APPS";
    public static final String EXTRA_HIGH_RISK_COUNT = "com.security.aegisscan.extra.HIGH_RISK_COUNT";
    public static final String EXTRA_MEDIUM_RISK_COUNT = "com.security.aegisscan.extra.MEDIUM_RISK_COUNT";
    public static final String EXTRA_LOW_RISK_COUNT = "com.security.aegisscan.extra.LOW_RISK_COUNT";
    public static final String EXTRA_SIDELOADED_COUNT = "com.security.aegisscan.extra.SIDELOADED_COUNT";
    public static final String EXTRA_HIDDEN_APPS_COUNT = "com.security.aegisscan.extra.HIDDEN_APPS_COUNT";
    public static final String EXTRA_DEVICE_AUDIT_SUMMARY = "com.security.aegisscan.extra.DEVICE_AUDIT_SUMMARY";
    public static final String EXTRA_HIGH_RISK_APP_NAMES = "com.security.aegisscan.extra.HIGH_RISK_APP_NAMES";

    private ActivitySecurityReportBinding binding;

    private int totalApps;
    private int highRiskCount;
    private int mediumRiskCount;
    private int lowRiskCount;
    private int sideloadedCount;
    private int hiddenAppsCount;
    private String deviceAuditSummary;
    private ArrayList<String> highRiskAppNames;

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        binding = ActivitySecurityReportBinding.inflate(getLayoutInflater());
        setContentView(binding.getRoot());

        binding.toolbar.setNavigationOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                finish();
            }
        });

        Intent intent = getIntent();
        totalApps = intent.getIntExtra(EXTRA_TOTAL_APPS, 0);
        highRiskCount = intent.getIntExtra(EXTRA_HIGH_RISK_COUNT, 0);
        mediumRiskCount = intent.getIntExtra(EXTRA_MEDIUM_RISK_COUNT, 0);
        lowRiskCount = intent.getIntExtra(EXTRA_LOW_RISK_COUNT, 0);
        sideloadedCount = intent.getIntExtra(EXTRA_SIDELOADED_COUNT, 0);
        hiddenAppsCount = intent.getIntExtra(EXTRA_HIDDEN_APPS_COUNT, 0);
        deviceAuditSummary = intent.getStringExtra(EXTRA_DEVICE_AUDIT_SUMMARY);
        highRiskAppNames = intent.getStringArrayListExtra(EXTRA_HIGH_RISK_APP_NAMES);
        if (highRiskAppNames == null) {
            highRiskAppNames = new ArrayList<>();
        }

        Log.i(TAG_INTENT, "SecurityReportActivity dibuka via Explicit Intent | total=" + totalApps
                + ", high=" + highRiskCount + ", medium=" + mediumRiskCount
                + ", low=" + lowRiskCount + ", sideloaded=" + sideloadedCount
                + ", hidden=" + hiddenAppsCount);

        renderReport();
        setupActions();
    }

    private void renderReport() {
        binding.tvReportTotal.setText(String.valueOf(totalApps));
        binding.tvReportHigh.setText(String.valueOf(highRiskCount));
        binding.tvReportMedium.setText(String.valueOf(mediumRiskCount));
        binding.tvReportLow.setText(String.valueOf(lowRiskCount));
        binding.tvReportSideloaded.setText(String.valueOf(sideloadedCount));
        binding.tvReportHidden.setText(String.valueOf(hiddenAppsCount));

        if (deviceAuditSummary != null && !deviceAuditSummary.trim().isEmpty()) {
            binding.tvReportDeviceAudit.setText(deviceAuditSummary.trim());
        } else {
            binding.tvReportDeviceAudit.setText("Status audit perangkat belum tersedia.");
        }

        if (highRiskAppNames.isEmpty()) {
            binding.tvReportHighRiskList.setText(R.string.report_high_risk_empty);
        } else {
            StringBuilder sb = new StringBuilder();
            for (int i = 0; i < highRiskAppNames.size(); i++) {
                if (i > 0) {
                    sb.append("\n");
                }
                sb.append(i + 1).append(". ").append(highRiskAppNames.get(i));
            }
            binding.tvReportHighRiskList.setText(sb.toString());
        }
    }

    private void setupActions() {
        binding.btnShareReport.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                shareAuditReport();
            }
        });

        binding.btnReportBack.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                finish();
            }
        });
    }

    private void shareAuditReport() {
        String reportText = DeviceSecurityEvaluator.formatShareReport(
                totalApps,
                highRiskCount,
                mediumRiskCount,
                lowRiskCount,
                sideloadedCount,
                hiddenAppsCount,
                deviceAuditSummary,
                highRiskAppNames
        );

        Intent sendIntent = new Intent(Intent.ACTION_SEND);
        sendIntent.setType("text/plain");
        sendIntent.putExtra(Intent.EXTRA_SUBJECT, getString(R.string.title_security_report));
        sendIntent.putExtra(Intent.EXTRA_TEXT, reportText);

        Log.i(TAG_INTENT, "Meluncurkan Implicit Intent ACTION_SEND untuk membagikan Laporan Audit");
        try {
            startActivity(Intent.createChooser(sendIntent, getString(R.string.btn_share_report)));
        } catch (ActivityNotFoundException e) {
            Toast.makeText(this, "Tidak ada aplikasi untuk membagikan laporan.", Toast.LENGTH_SHORT).show();
        }
    }
}
