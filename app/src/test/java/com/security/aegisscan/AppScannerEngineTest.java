package com.security.aegisscan;

import com.security.aegisscan.data.model.RiskLevel;
import com.security.aegisscan.data.scanner.AppScannerEngine;
import com.security.aegisscan.data.scanner.PermissionCatalog;

import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;

/**
 * Unit test JUnit 4 untuk memverifikasi algoritma penilaian risiko di AppScannerEngine.
 */
public class AppScannerEngineTest {

    @Test
    public void sideloadedWithOneCriticalPermission_isHighRisk() {
        AppScannerEngine.RiskResult result = AppScannerEngine.evaluateRisk(
                true,
                "Package Installer (APK manual)",
                Collections.singletonList(PermissionCatalog.READ_SMS)
        );
        assertEquals(RiskLevel.HIGH, result.riskLevel);
        assertFalse(result.reasons.isEmpty());
    }

    @Test
    public void playStoreWithThreeCriticalPermissions_isHighRisk() {
        AppScannerEngine.RiskResult result = AppScannerEngine.evaluateRisk(
                false,
                "Google Play Store",
                Arrays.asList(
                        PermissionCatalog.READ_SMS,
                        PermissionCatalog.BIND_ACCESSIBILITY_SERVICE,
                        PermissionCatalog.SYSTEM_ALERT_WINDOW
                )
        );
        assertEquals(RiskLevel.HIGH, result.riskLevel);
    }

    @Test
    public void sideloadedWithoutCriticalPermission_isMediumRisk() {
        AppScannerEngine.RiskResult result = AppScannerEngine.evaluateRisk(
                true,
                "Package Installer (APK manual)",
                Collections.singletonList(PermissionCatalog.CAMERA)
        );
        assertEquals(RiskLevel.MEDIUM, result.riskLevel);
    }

    @Test
    public void playStoreWithThreeRegularPermissions_isMediumRisk() {
        AppScannerEngine.RiskResult result = AppScannerEngine.evaluateRisk(
                false,
                "Google Play Store",
                Arrays.asList(
                        PermissionCatalog.CAMERA,
                        PermissionCatalog.RECORD_AUDIO,
                        PermissionCatalog.ACCESS_FINE_LOCATION
                )
        );
        assertEquals(RiskLevel.MEDIUM, result.riskLevel);
    }

    @Test
    public void playStoreWithNormalPermissions_isLowRisk() {
        AppScannerEngine.RiskResult result = AppScannerEngine.evaluateRisk(
                false,
                "Google Play Store",
                Collections.singletonList(PermissionCatalog.CAMERA)
        );
        assertEquals(RiskLevel.LOW, result.riskLevel);
    }
}
