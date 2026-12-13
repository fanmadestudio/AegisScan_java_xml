package com.security.aegisscan;

import com.security.aegisscan.data.model.DeviceSecurityAudit;
import com.security.aegisscan.data.model.DeviceSecurityAudit.CheckItem;
import com.security.aegisscan.data.model.DeviceSecurityAudit.Status;
import com.security.aegisscan.data.scanner.DeviceSecurityEvaluator;
import com.security.aegisscan.data.scanner.PermissionCatalog;

import org.junit.Test;

import java.util.Arrays;
import java.util.Collections;
import java.util.GregorianCalendar;
import java.util.List;
import java.util.Locale;
import java.util.TimeZone;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

/**
 * Unit test JUnit 4 untuk DeviceSecurityEvaluator, kelengkapan PermissionCatalog,
 * dan format teks laporan bagikan.
 */
public class DeviceSecurityAuditUnitTest {

    private static long utcMillis(int year, int month1Based, int day) {
        GregorianCalendar cal = new GregorianCalendar(TimeZone.getTimeZone("UTC"), Locale.US);
        cal.clear();
        cal.set(year, month1Based - 1, day, 12, 0, 0);
        return cal.getTimeInMillis();
    }

    private static CheckItem findItem(DeviceSecurityAudit audit, String id) {
        for (CheckItem item : audit.getItems()) {
            if (id.equals(item.getId())) {
                return item;
            }
        }
        return null;
    }

    @Test
    public void securityPatch_within120Days_isSafe() {
        long ref = utcMillis(2026, 12, 13);
        CheckItem item = DeviceSecurityEvaluator.evaluateSecurityPatch("2026-10-05", ref);
        assertEquals(Status.SAFE, item.getStatus());
    }

    @Test
    public void securityPatch_between121And365Days_isWarning() {
        long ref = utcMillis(2026, 12, 13);
        CheckItem item = DeviceSecurityEvaluator.evaluateSecurityPatch("2026-05-01", ref);
        assertEquals(Status.WARNING, item.getStatus());
    }

    @Test
    public void securityPatch_olderThan365Days_isDanger() {
        long ref = utcMillis(2026, 12, 13);
        CheckItem item = DeviceSecurityEvaluator.evaluateSecurityPatch("2025-01-05", ref);
        assertEquals(Status.DANGER, item.getStatus());
    }

    @Test
    public void securityPatch_invalidOrNullFormat_isWarning() {
        long ref = utcMillis(2026, 12, 13);
        assertEquals(Status.WARNING, DeviceSecurityEvaluator.evaluateSecurityPatch("invalid-date", ref).getStatus());
        assertEquals(Status.WARNING, DeviceSecurityEvaluator.evaluateSecurityPatch(null, ref).getStatus());
        assertEquals(-1L, DeviceSecurityEvaluator.calculatePatchAgeDays("2026-13-45", ref));
    }

    @Test
    public void allSafeSignals_producesSafeOverallAudit() {
        long ref = utcMillis(2026, 12, 13);
        DeviceSecurityEvaluator.Snapshot snap = new DeviceSecurityEvaluator.Snapshot(
                true, false, false, true, "2026-11-05", ref, 0, 0
        );
        DeviceSecurityAudit audit = DeviceSecurityEvaluator.evaluate(snap);

        assertEquals(6, audit.getItems().size());
        assertEquals(6, audit.getSafeCount());
        assertEquals(0, audit.getWarningCount());
        assertEquals(0, audit.getDangerCount());
        assertEquals(Status.SAFE, audit.getOverallStatus());
    }

    @Test
    public void insecureLockScreenAndAdbAndElevatedApps_producesExpectedStatuses() {
        long ref = utcMillis(2026, 12, 13);
        DeviceSecurityEvaluator.Snapshot snap = new DeviceSecurityEvaluator.Snapshot(
                false, true, true, false, "2026-11-05", ref, 1, 0
        );
        DeviceSecurityAudit audit = DeviceSecurityEvaluator.evaluate(snap);

        assertEquals(Status.DANGER, audit.getOverallStatus());
        CheckItem lock = findItem(audit, "lock_screen");
        CheckItem adb = findItem(audit, "adb");
        CheckItem elevated = findItem(audit, "elevated_apps");

        assertNotNull(lock);
        assertNotNull(adb);
        assertNotNull(elevated);
        assertEquals(Status.DANGER, lock.getStatus());
        assertEquals(Status.WARNING, adb.getStatus());
        assertEquals(Status.WARNING, elevated.getStatus());
    }

    @Test
    public void sideloadedElevatedApp_isDanger() {
        long ref = utcMillis(2026, 12, 13);
        DeviceSecurityEvaluator.Snapshot snap = new DeviceSecurityEvaluator.Snapshot(
                true, false, false, true, "2026-11-05", ref, 0, 2
        );
        DeviceSecurityAudit audit = DeviceSecurityEvaluator.evaluate(snap);

        CheckItem elevated = findItem(audit, "elevated_apps");
        assertNotNull(elevated);
        assertEquals(Status.DANGER, elevated.getStatus());
        assertEquals(Status.DANGER, audit.getOverallStatus());
    }

    @Test
    public void permissionCatalog_containsAllTwelvePermissions() {
        List<PermissionCatalog.Info> all = PermissionCatalog.getAllInfos();
        assertEquals(12, all.size());

        int criticalCount = 0;
        int regularCount = 0;
        for (PermissionCatalog.Info info : all) {
            assertFalseOrNonEmpty(info.getPermission());
            assertFalseOrNonEmpty(info.getLabel());
            assertFalseOrNonEmpty(info.getDescription());
            if (info.isCritical()) {
                criticalCount++;
            } else {
                regularCount++;
            }
        }
        assertEquals(6, criticalCount);
        assertEquals(6, regularCount);
    }

    @Test
    public void formatShareReport_containsStatisticsAuditAndAppList() {
        String text = DeviceSecurityEvaluator.formatShareReport(
                25, 2, 5, 18, 3, 1,
                "5 Aman • 1 Perhatian • 0 Berisiko",
                Arrays.asList("App A (com.a)", "App B (com.b)")
        );
        assertTrue(text.contains("AegisScan v1.2.0"));
        assertTrue(text.contains("Total Aplikasi Dipindai : 25"));
        assertTrue(text.contains("Risiko Tinggi           : 2"));
        assertTrue(text.contains("Aplikasi Tersembunyi    : 1"));
        assertTrue(text.contains("5 Aman • 1 Perhatian • 0 Berisiko"));
        assertTrue(text.contains("1. App A (com.a)"));
        assertTrue(text.contains("2. App B (com.b)"));

        String emptyText = DeviceSecurityEvaluator.formatShareReport(
                10, 0, 0, 10, 0, 0, null, Collections.<String>emptyList()
        );
        assertTrue(emptyText.contains("Tidak ditemukan aplikasi berisiko tinggi."));
    }

    private static void assertFalseOrNonEmpty(String value) {
        assertNotNull(value);
        assertTrue(!value.trim().isEmpty());
    }
}
