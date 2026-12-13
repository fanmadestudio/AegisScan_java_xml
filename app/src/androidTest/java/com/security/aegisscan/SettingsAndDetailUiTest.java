package com.security.aegisscan;

import android.content.Context;
import android.content.Intent;

import androidx.test.core.app.ActivityScenario;
import androidx.test.core.app.ApplicationProvider;
import androidx.test.ext.junit.runners.AndroidJUnit4;

import com.security.aegisscan.data.local.ScanCacheRepository;
import com.security.aegisscan.data.local.SettingsManager;
import com.security.aegisscan.data.model.RiskLevel;
import com.security.aegisscan.data.model.ScannedApp;
import com.security.aegisscan.data.scanner.AppScannerEngine;
import com.security.aegisscan.data.scanner.PermissionCatalog;
import com.security.aegisscan.ui.activities.AppDetailActivity;
import com.security.aegisscan.ui.activities.SettingsActivity;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.util.Collections;
import java.util.List;

import static androidx.test.espresso.Espresso.onView;
import static androidx.test.espresso.action.ViewActions.clearText;
import static androidx.test.espresso.action.ViewActions.click;
import static androidx.test.espresso.action.ViewActions.closeSoftKeyboard;
import static androidx.test.espresso.action.ViewActions.typeText;
import static androidx.test.espresso.assertion.ViewAssertions.matches;
import static androidx.test.espresso.matcher.ViewMatchers.isDisplayed;
import static androidx.test.espresso.matcher.ViewMatchers.withId;
import static androidx.test.espresso.matcher.ViewMatchers.withText;
import static com.security.aegisscan.EspressoTestActions.nestedScrollTo;
import static org.hamcrest.Matchers.containsString;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

/**
 * Instrumented UI Test (Espresso) untuk SettingsActivity dan AppDetailActivity.
 */
@RunWith(AndroidJUnit4.class)
public class SettingsAndDetailUiTest {

    private static final String DUMMY_API_KEY = "test_api_key_12345";
    private static final String DUMMY_APP_NAME = "Demo Sideload App";
    private static final String DUMMY_PACKAGE = "com.example.demosideload";
    private static final String DUMMY_VERSION = "1.2.3";
    private static final String DUMMY_INSTALLER_PKG = "com.android.packageinstaller";
    private static final String DUMMY_INSTALLER_NAME = "Package Installer (APK manual)";
    private static final String DUMMY_APK_PATH = "/data/app/com.example.demosideload/base.apk";
    private static final String DUMMY_SHA256 =
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

    private Context appContext;
    private SettingsManager settingsManager;
    private String originalApiKey;

    @Before
    public void setUp() {
        appContext = ApplicationProvider.getApplicationContext();
        settingsManager = new SettingsManager(appContext);
        originalApiKey = settingsManager.getApiKey();
        settingsManager.saveApiKey("");
        ScanCacheRepository.getInstance().replaceAll(Collections.emptyList());
    }

    @After
    public void tearDown() {
        settingsManager.saveApiKey(originalApiKey != null ? originalApiKey : "");
        ScanCacheRepository.getInstance().replaceAll(Collections.emptyList());
    }

    @Test
    public void settings_saveAndClearApiKey_updatesPreferences() {
        try (ActivityScenario<SettingsActivity> ignored = ActivityScenario.launch(SettingsActivity.class)) {
            onView(withId(R.id.etApiKey))
                    .perform(nestedScrollTo(), clearText(), typeText(DUMMY_API_KEY), closeSoftKeyboard());
            onView(withId(R.id.btnSaveApiKey))
                    .perform(nestedScrollTo(), click());

            assertTrue(settingsManager.hasApiKey());
            assertEquals(DUMMY_API_KEY, settingsManager.getApiKey());

            onView(withId(R.id.etApiKey))
                    .perform(nestedScrollTo(), clearText(), closeSoftKeyboard());
            onView(withId(R.id.btnSaveApiKey))
                    .perform(nestedScrollTo(), click());

            assertFalse(settingsManager.hasApiKey());
            assertEquals("", settingsManager.getApiKey());
        }
    }

    @Test
    public void appDetail_withCachedApp_displaysRiskAndPermissions() {
        List<String> permissions = Collections.singletonList(PermissionCatalog.READ_SMS);
        AppScannerEngine.RiskResult riskResult = AppScannerEngine.evaluateRisk(
                true,
                DUMMY_INSTALLER_NAME,
                permissions
        );

        ScannedApp dummyApp = new ScannedApp(
                DUMMY_APP_NAME,
                DUMMY_PACKAGE,
                DUMMY_VERSION,
                null,
                DUMMY_INSTALLER_PKG,
                DUMMY_INSTALLER_NAME,
                true,
                permissions,
                RiskLevel.HIGH,
                riskResult.reasons,
                DUMMY_APK_PATH,
                DUMMY_SHA256
        );
        ScanCacheRepository.getInstance().replaceAll(Collections.singletonList(dummyApp));

        Intent intent = new Intent(appContext, AppDetailActivity.class);
        intent.putExtra(AppDetailActivity.EXTRA_PACKAGE_NAME, DUMMY_PACKAGE);

        try (ActivityScenario<AppDetailActivity> ignored = ActivityScenario.launch(intent)) {
            onView(withId(R.id.tvDetailAppName))
                    .perform(nestedScrollTo())
                    .check(matches(allOfDisplayedWithText(DUMMY_APP_NAME)));
            onView(withId(R.id.tvDetailPackage))
                    .perform(nestedScrollTo())
                    .check(matches(allOfDisplayedWithText(DUMMY_PACKAGE)));
            onView(withId(R.id.tvDetailInstallerBadge))
                    .perform(nestedScrollTo())
                    .check(matches(allOfDisplayedWithText("Sideloaded")));
            onView(withId(R.id.tvDetailRiskBadge))
                    .perform(nestedScrollTo())
                    .check(matches(allOfDisplayedWithText("Risiko Tinggi")));

            onView(withId(R.id.tvRiskReasonTitle))
                    .perform(nestedScrollTo())
                    .check(matches(allOfDisplayedWithText("Mengapa aplikasi ini berisiko TINGGI?")));
            onView(withId(R.id.tvRiskReasonsBody))
                    .perform(nestedScrollTo())
                    .check(matches(withText(containsString("Membaca SMS"))));

            onView(withId(R.id.tvPermissionsHeading))
                    .perform(nestedScrollTo())
                    .check(matches(allOfDisplayedWithText("Izin Sensitif (1)")));
            onView(withText("Membaca SMS"))
                    .perform(nestedScrollTo())
                    .check(matches(isDisplayed()));
            onView(withText("KRITIS"))
                    .perform(nestedScrollTo())
                    .check(matches(isDisplayed()));
            onView(withText("READ_SMS"))
                    .perform(nestedScrollTo())
                    .check(matches(isDisplayed()));

            onView(withId(R.id.tvSha256))
                    .perform(nestedScrollTo())
                    .check(matches(allOfDisplayedWithText(DUMMY_SHA256)));

            onView(withId(R.id.btnOpenAppSettings))
                    .perform(nestedScrollTo())
                    .check(matches(isDisplayed()));
        }
    }

    private static org.hamcrest.Matcher<android.view.View> allOfDisplayedWithText(String expectedText) {
        return org.hamcrest.Matchers.allOf(isDisplayed(), withText(expectedText));
    }
}
