package com.security.aegisscan;

import com.security.aegisscan.data.model.InstallSourceType;
import com.security.aegisscan.data.model.PermissionStatus;
import com.security.aegisscan.data.model.RiskLevel;
import com.security.aegisscan.data.scanner.PermissionCatalog;
import com.security.aegisscan.data.scanner.RiskScoringPolicy;

import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;

/**
 * Unit test JUnit 4 untuk 10+ skenario kebijakan penilaian risiko di RiskScoringPolicy (v1.2.0).
 */
public class RiskScoringUnitTest {

    private static PermissionStatus perm(String constant, boolean granted) {
        PermissionCatalog.Info info = PermissionCatalog.infoOf(constant);
        return new PermissionStatus(
                info.getPermission(),
                info.getLabel(),
                info.getDescription(),
                granted,
                info.isCritical()
        );
    }

    @Test
    public void scenario01_oemVerifiedApp_isAlwaysLowRisk() {
        List<PermissionStatus> perms = Arrays.asList(
                perm(PermissionCatalog.READ_SMS, true),
                perm(PermissionCatalog.BIND_ACCESSIBILITY_SERVICE, true)
        );
        RiskScoringPolicy.Result res = RiskScoringPolicy.evaluate(
                InstallSourceType.OEM_VERIFIED,
                "Samsung Preload Installer",
                perms,
                true,
                false,
                true
        );
        assertEquals(RiskLevel.LOW, res.riskLevel);
        assertFalse(res.reasons.isEmpty());
    }

    @Test
    public void scenario02_sideloadedWithCriticalPermission_isHighRisk() {
        List<PermissionStatus> perms = Collections.singletonList(
                perm(PermissionCatalog.READ_SMS, false)
        );
        RiskScoringPolicy.Result res = RiskScoringPolicy.evaluate(
                InstallSourceType.SIDELOADED,
                "Package Installer (APK manual)",
                perms,
                false,
                false,
                false
        );
        assertEquals(RiskLevel.HIGH, res.riskLevel);
        assertFalse(res.reasons.isEmpty());
    }

    @Test
    public void scenario03_sideloadedWithActiveAccessibility_isHighRisk() {
        RiskScoringPolicy.Result res = RiskScoringPolicy.evaluate(
                InstallSourceType.SIDELOADED,
                "Package Installer (APK manual)",
                Collections.<PermissionStatus>emptyList(),
                true,
                false,
                false
        );
        assertEquals(RiskLevel.HIGH, res.riskLevel);
    }

    @Test
    public void scenario04_sideloadedWithActiveDeviceAdmin_isHighRisk() {
        RiskScoringPolicy.Result res = RiskScoringPolicy.evaluate(
                InstallSourceType.SIDELOADED,
                "Tidak diketahui (instalasi manual / ADB)",
                Collections.<PermissionStatus>emptyList(),
                false,
                true,
                false
        );
        assertEquals(RiskLevel.HIGH, res.riskLevel);
    }

    @Test
    public void scenario05_sideloadedHiddenAppWithSensitivePermission_isHighRisk() {
        List<PermissionStatus> perms = Collections.singletonList(
                perm(PermissionCatalog.RECORD_AUDIO, false)
        );
        RiskScoringPolicy.Result res = RiskScoringPolicy.evaluate(
                InstallSourceType.SIDELOADED,
                "Package Installer (APK manual)",
                perms,
                false,
                false,
                true
        );
        assertEquals(RiskLevel.HIGH, res.riskLevel);
    }

    @Test
    public void scenario06_sideloadedWithoutCriticalPermission_isMediumRisk() {
        List<PermissionStatus> perms = Collections.singletonList(
                perm(PermissionCatalog.CAMERA, true)
        );
        RiskScoringPolicy.Result res = RiskScoringPolicy.evaluate(
                InstallSourceType.SIDELOADED,
                "Package Installer (APK manual)",
                perms,
                false,
                false,
                false
        );
        assertEquals(RiskLevel.MEDIUM, res.riskLevel);
    }

    @Test
    public void scenario07_officialStoreWithAccessibilityAndActiveSms_isHighRisk() {
        List<PermissionStatus> perms = Arrays.asList(
                perm(PermissionCatalog.READ_SMS, true),
                perm(PermissionCatalog.BIND_ACCESSIBILITY_SERVICE, true)
        );
        RiskScoringPolicy.Result res = RiskScoringPolicy.evaluate(
                InstallSourceType.PLAY_STORE,
                "Google Play Store",
                perms,
                true,
                false,
                false
        );
        assertEquals(RiskLevel.HIGH, res.riskLevel);
    }

    @Test
    public void scenario08_officialStoreWithThreeActiveCriticalPermissions_isHighRisk() {
        List<PermissionStatus> perms = Arrays.asList(
                perm(PermissionCatalog.READ_SMS, true),
                perm(PermissionCatalog.SYSTEM_ALERT_WINDOW, true),
                perm(PermissionCatalog.REQUEST_INSTALL_PACKAGES, true)
        );
        RiskScoringPolicy.Result res = RiskScoringPolicy.evaluate(
                InstallSourceType.TRUSTED_STORE,
                "Samsung Galaxy Store",
                perms,
                false,
                false,
                false
        );
        assertEquals(RiskLevel.HIGH, res.riskLevel);
    }

    @Test
    public void scenario09_officialStoreWithOneToTwoActiveCriticalPermissions_isMediumRisk() {
        List<PermissionStatus> perms = Arrays.asList(
                perm(PermissionCatalog.SYSTEM_ALERT_WINDOW, true),
                perm(PermissionCatalog.REQUEST_INSTALL_PACKAGES, false)
        );
        RiskScoringPolicy.Result res = RiskScoringPolicy.evaluate(
                InstallSourceType.PLAY_STORE,
                "Google Play Store",
                perms,
                false,
                false,
                false
        );
        assertEquals(RiskLevel.MEDIUM, res.riskLevel);
    }

    @Test
    public void scenario10_officialStoreWithFourActiveRegularPermissions_isMediumRisk() {
        List<PermissionStatus> perms = Arrays.asList(
                perm(PermissionCatalog.CAMERA, true),
                perm(PermissionCatalog.RECORD_AUDIO, true),
                perm(PermissionCatalog.READ_CONTACTS, true),
                perm(PermissionCatalog.ACCESS_FINE_LOCATION, true)
        );
        RiskScoringPolicy.Result res = RiskScoringPolicy.evaluate(
                InstallSourceType.PLAY_STORE,
                "Google Play Store",
                perms,
                false,
                false,
                false
        );
        assertEquals(RiskLevel.MEDIUM, res.riskLevel);
    }

    @Test
    public void scenario11_officialStoreWithThreeManifestCriticalNotGranted_isMediumRisk() {
        List<PermissionStatus> perms = Arrays.asList(
                perm(PermissionCatalog.READ_SMS, false),
                perm(PermissionCatalog.RECEIVE_SMS, false),
                perm(PermissionCatalog.SYSTEM_ALERT_WINDOW, false)
        );
        RiskScoringPolicy.Result res = RiskScoringPolicy.evaluate(
                InstallSourceType.PLAY_STORE,
                "Google Play Store",
                perms,
                false,
                false,
                false
        );
        assertEquals(RiskLevel.MEDIUM, res.riskLevel);
    }

    @Test
    public void scenario12_officialStoreWithNormalPermissions_isLowRisk() {
        List<PermissionStatus> perms = Arrays.asList(
                perm(PermissionCatalog.CAMERA, true),
                perm(PermissionCatalog.ACCESS_FINE_LOCATION, false)
        );
        RiskScoringPolicy.Result res = RiskScoringPolicy.evaluate(
                InstallSourceType.PLAY_STORE,
                "Google Play Store",
                perms,
                false,
                false,
                false
        );
        assertEquals(RiskLevel.LOW, res.riskLevel);
    }
}
