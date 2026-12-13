package com.security.aegisscan;

import android.content.Context;
import android.content.Intent;

import androidx.test.core.app.ActivityScenario;
import androidx.test.core.app.ApplicationProvider;
import androidx.test.ext.junit.runners.AndroidJUnit4;

import com.security.aegisscan.data.local.ScanCacheRepository;
import com.security.aegisscan.ui.activities.MainActivity;
import com.security.aegisscan.ui.activities.SecurityReportActivity;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;

import static androidx.test.espresso.Espresso.onView;
import static androidx.test.espresso.action.ViewActions.click;
import static androidx.test.espresso.action.ViewActions.closeSoftKeyboard;
import static androidx.test.espresso.action.ViewActions.scrollTo;
import static androidx.test.espresso.action.ViewActions.typeText;
import static androidx.test.espresso.assertion.ViewAssertions.matches;
import static androidx.test.espresso.matcher.ViewMatchers.isChecked;
import static androidx.test.espresso.matcher.ViewMatchers.isDisplayed;
import static androidx.test.espresso.matcher.ViewMatchers.isNotChecked;
import static androidx.test.espresso.matcher.ViewMatchers.withId;
import static androidx.test.espresso.matcher.ViewMatchers.withText;
import static com.security.aegisscan.EspressoTestActions.nestedScrollTo;
import static org.hamcrest.Matchers.containsString;

/**
 * Suite UI Testing Espresso utama AegisScan v1.2.0 (XML + Material 3 + Multi-Activity).
 */
@RunWith(AndroidJUnit4.class)
public class AegisScanUiTest {

    @Before
    public void setUp() {
        ScanCacheRepository.getInstance().replaceAll(Collections.emptyList());
    }

    @After
    public void tearDown() {
        ScanCacheRepository.getInstance().replaceAll(Collections.emptyList());
    }

    @Test
    public void dashboard_displaysCoreComponentsAndDeviceAuditCard() {
        try (ActivityScenario<MainActivity> ignored = ActivityScenario.launch(MainActivity.class)) {
            onView(withId(R.id.cardSummary)).check(matches(isDisplayed()));
            onView(withId(R.id.tvStatTotal)).check(matches(isDisplayed()));
            onView(withId(R.id.tvStatHigh)).check(matches(isDisplayed()));
            onView(withId(R.id.tvStatMedium)).check(matches(isDisplayed()));
            onView(withId(R.id.tvStatSideloaded)).check(matches(isDisplayed()));

            onView(withId(R.id.cardDeviceAudit)).check(matches(isDisplayed()));
            onView(withId(R.id.tvAuditSummary)).check(matches(isDisplayed()));

            onView(withId(R.id.btnStartScan)).check(matches(isDisplayed()));
            onView(withId(R.id.btnOpenReport)).check(matches(isDisplayed()));
            onView(withId(R.id.etSearch)).check(matches(isDisplayed()));
            onView(withId(R.id.chipGroupFilter)).check(matches(isDisplayed()));
        }
    }

    @Test
    public void dashboard_allFiveFilterChips_canBeSelected() {
        try (ActivityScenario<MainActivity> ignored = ActivityScenario.launch(MainActivity.class)) {
            onView(withId(R.id.chipAll)).check(matches(isChecked()));

            onView(withId(R.id.chipHigh)).perform(scrollTo(), click());
            onView(withId(R.id.chipHigh)).check(matches(isChecked()));
            onView(withId(R.id.chipAll)).check(matches(isNotChecked()));

            onView(withId(R.id.chipMedium)).perform(scrollTo(), click());
            onView(withId(R.id.chipMedium)).check(matches(isChecked()));
            onView(withId(R.id.chipHigh)).check(matches(isNotChecked()));

            onView(withId(R.id.chipLow)).perform(scrollTo(), click());
            onView(withId(R.id.chipLow)).check(matches(isChecked()));
            onView(withId(R.id.chipMedium)).check(matches(isNotChecked()));

            onView(withId(R.id.chipSideloaded)).perform(scrollTo(), click());
            onView(withId(R.id.chipSideloaded)).check(matches(isChecked()));
            onView(withId(R.id.chipLow)).check(matches(isNotChecked()));

            onView(withId(R.id.chipAll)).perform(scrollTo(), click());
            onView(withId(R.id.chipAll)).check(matches(isChecked()));
            onView(withId(R.id.chipSideloaded)).check(matches(isNotChecked()));
        }
    }

    @Test
    public void dashboard_searchInput_acceptsText() {
        try (ActivityScenario<MainActivity> ignored = ActivityScenario.launch(MainActivity.class)) {
            onView(withId(R.id.etSearch))
                    .perform(click(), typeText("whatsapp"), closeSoftKeyboard());
            onView(withId(R.id.etSearch))
                    .check(matches(withText("whatsapp")));
        }
    }

    @Test
    public void dashboard_navigateToSettings_displaysApiKeyAndWhitelistCard() {
        try (ActivityScenario<MainActivity> ignored = ActivityScenario.launch(MainActivity.class)) {
            onView(withId(R.id.action_settings)).perform(click());

            onView(withText(R.string.title_settings)).check(matches(isDisplayed()));
            onView(withId(R.id.etApiKey)).perform(nestedScrollTo()).check(matches(isDisplayed()));
            onView(withId(R.id.btnSaveApiKey)).perform(nestedScrollTo()).check(matches(isDisplayed()));
            onView(withId(R.id.cardWhitelist)).perform(nestedScrollTo()).check(matches(isDisplayed()));
            onView(withId(R.id.tvWhitelistTitle)).perform(nestedScrollTo()).check(matches(isDisplayed()));
        }
    }

    @Test
    public void securityReport_withExplicitIntentExtras_displaysSummaryAndShareButton() {
        Context context = ApplicationProvider.getApplicationContext();
        Intent intent = new Intent(context, SecurityReportActivity.class);
        intent.putExtra(SecurityReportActivity.EXTRA_TOTAL_APPS, 18);
        intent.putExtra(SecurityReportActivity.EXTRA_HIGH_RISK_COUNT, 2);
        intent.putExtra(SecurityReportActivity.EXTRA_MEDIUM_RISK_COUNT, 4);
        intent.putExtra(SecurityReportActivity.EXTRA_LOW_RISK_COUNT, 12);
        intent.putExtra(SecurityReportActivity.EXTRA_SIDELOADED_COUNT, 3);
        intent.putExtra(SecurityReportActivity.EXTRA_HIDDEN_APPS_COUNT, 1);
        intent.putExtra(SecurityReportActivity.EXTRA_DEVICE_AUDIT_SUMMARY,
                "5 Aman • 1 Perhatian • 0 Berisiko");
        intent.putStringArrayListExtra(
                SecurityReportActivity.EXTRA_HIGH_RISK_APP_NAMES,
                new ArrayList<>(Arrays.asList("Suspicious APK (com.bad.apk)", "Hidden Tool (com.hidden.tool)"))
        );

        try (ActivityScenario<SecurityReportActivity> ignored = ActivityScenario.launch(intent)) {
            onView(withText(R.string.title_security_report)).check(matches(isDisplayed()));
            onView(withId(R.id.tvReportExecutiveTitle))
                    .perform(nestedScrollTo())
                    .check(matches(isDisplayed()));
            onView(withId(R.id.tvReportTotal))
                    .perform(nestedScrollTo())
                    .check(matches(withText("18")));
            onView(withId(R.id.tvReportHigh))
                    .perform(nestedScrollTo())
                    .check(matches(withText("2")));
            onView(withId(R.id.tvReportMedium))
                    .perform(nestedScrollTo())
                    .check(matches(withText("4")));
            onView(withId(R.id.tvReportLow))
                    .perform(nestedScrollTo())
                    .check(matches(withText("12")));
            onView(withId(R.id.tvReportSideloaded))
                    .perform(nestedScrollTo())
                    .check(matches(withText("3")));
            onView(withId(R.id.tvReportHidden))
                    .perform(nestedScrollTo())
                    .check(matches(withText("1")));

            onView(withId(R.id.tvReportDeviceAudit))
                    .perform(nestedScrollTo())
                    .check(matches(withText(containsString("5 Aman"))));
            onView(withId(R.id.tvReportHighRiskList))
                    .perform(nestedScrollTo())
                    .check(matches(withText(containsString("Suspicious APK"))));

            onView(withId(R.id.btnShareReport))
                    .perform(nestedScrollTo())
                    .check(matches(isDisplayed()));
            onView(withId(R.id.btnReportBack))
                    .perform(nestedScrollTo())
                    .check(matches(isDisplayed()));
        }
    }
}
