package com.security.aegisscan;

import androidx.test.ext.junit.rules.ActivityScenarioRule;
import androidx.test.ext.junit.runners.AndroidJUnit4;

import com.security.aegisscan.data.local.ScanCacheRepository;
import com.security.aegisscan.ui.activities.MainActivity;

import org.junit.After;
import org.junit.Before;
import org.junit.Rule;
import org.junit.Test;
import org.junit.runner.RunWith;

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

/**
 * Instrumented UI Test (Espresso) untuk Dashboard utama (MainActivity).
 */
@RunWith(AndroidJUnit4.class)
public class MainActivityUiTest {

    @Rule
    public ActivityScenarioRule<MainActivity> activityRule =
            new ActivityScenarioRule<>(MainActivity.class);

    @Before
    public void setUp() {
        ScanCacheRepository.getInstance().replaceAll(Collections.emptyList());
    }

    @After
    public void tearDown() {
        ScanCacheRepository.getInstance().replaceAll(Collections.emptyList());
    }

    @Test
    public void dashboard_displaysSummaryCardAndCoreControls() {
        onView(withId(R.id.tvStatTotal)).check(matches(isDisplayed()));
        onView(withId(R.id.tvStatHigh)).check(matches(isDisplayed()));
        onView(withId(R.id.tvStatMedium)).check(matches(isDisplayed()));
        onView(withId(R.id.tvStatSideloaded)).check(matches(isDisplayed()));

        onView(withId(R.id.btnStartScan)).check(matches(isDisplayed()));
        onView(withId(R.id.etSearch)).check(matches(isDisplayed()));
        onView(withId(R.id.chipGroupFilter)).check(matches(isDisplayed()));
    }

    @Test
    public void dashboard_filterChips_canBeSelected() {
        onView(withId(R.id.chipAll)).check(matches(isChecked()));

        onView(withId(R.id.chipHigh)).perform(scrollTo(), click());
        onView(withId(R.id.chipHigh)).check(matches(isChecked()));
        onView(withId(R.id.chipAll)).check(matches(isNotChecked()));

        onView(withId(R.id.chipMedium)).perform(scrollTo(), click());
        onView(withId(R.id.chipMedium)).check(matches(isChecked()));
        onView(withId(R.id.chipHigh)).check(matches(isNotChecked()));

        onView(withId(R.id.chipSideloaded)).perform(scrollTo(), click());
        onView(withId(R.id.chipSideloaded)).check(matches(isChecked()));
        onView(withId(R.id.chipMedium)).check(matches(isNotChecked()));

        onView(withId(R.id.chipAll)).perform(scrollTo(), click());
        onView(withId(R.id.chipAll)).check(matches(isChecked()));
        onView(withId(R.id.chipSideloaded)).check(matches(isNotChecked()));
    }

    @Test
    public void dashboard_searchInput_acceptsAndDisplaysText() {
        onView(withId(R.id.etSearch))
                .perform(click(), typeText("chrome"), closeSoftKeyboard());
        onView(withId(R.id.etSearch))
                .check(matches(withText("chrome")));
    }

    @Test
    public void dashboard_menuSettings_opensSettingsActivity() {
        onView(withId(R.id.action_settings)).perform(click());

        onView(withText(R.string.title_settings)).check(matches(isDisplayed()));
        onView(withId(R.id.etApiKey)).check(matches(isDisplayed()));
        onView(withId(R.id.btnSaveApiKey)).check(matches(isDisplayed()));
    }
}
