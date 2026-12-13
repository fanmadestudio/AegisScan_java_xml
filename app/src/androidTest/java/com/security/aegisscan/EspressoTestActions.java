package com.security.aegisscan;

import android.graphics.Rect;
import android.view.View;
import android.view.ViewParent;
import android.widget.HorizontalScrollView;
import android.widget.ListView;
import android.widget.ScrollView;

import androidx.core.widget.NestedScrollView;
import androidx.test.espresso.UiController;
import androidx.test.espresso.ViewAction;
import androidx.test.espresso.matcher.ViewMatchers;

import org.hamcrest.Matcher;

import static androidx.test.espresso.matcher.ViewMatchers.isAssignableFrom;
import static androidx.test.espresso.matcher.ViewMatchers.isDescendantOfA;
import static androidx.test.espresso.matcher.ViewMatchers.isDisplayingAtLeast;
import static androidx.test.espresso.matcher.ViewMatchers.withEffectiveVisibility;
import static org.hamcrest.Matchers.allOf;
import static org.hamcrest.Matchers.anyOf;

/**
 * Helper ViewAction Espresso untuk melakukan scroll pada view yang berada di dalam
 * NestedScrollView (karena ViewActions.scrollTo() bawaan hanya mendukung ScrollView klasik).
 */
final class EspressoTestActions {

    private EspressoTestActions() {
    }

    static ViewAction nestedScrollTo() {
        return new ViewAction() {
            @Override
            public Matcher<View> getConstraints() {
                return allOf(
                        withEffectiveVisibility(ViewMatchers.Visibility.VISIBLE),
                        isDescendantOfA(anyOf(
                                isAssignableFrom(NestedScrollView.class),
                                isAssignableFrom(ScrollView.class),
                                isAssignableFrom(HorizontalScrollView.class),
                                isAssignableFrom(ListView.class)
                        ))
                );
            }

            @Override
            public String getDescription() {
                return "scroll to view inside NestedScrollView or ScrollView";
            }

            @Override
            public void perform(UiController uiController, View view) {
                if (isDisplayingAtLeast(90).matches(view)) {
                    return;
                }
                ViewParent parent = view.getParent();
                while (parent != null && !(parent instanceof NestedScrollView)) {
                    parent = parent.getParent();
                }
                if (parent instanceof NestedScrollView) {
                    NestedScrollView scrollView = (NestedScrollView) parent;
                    Rect rect = new Rect();
                    view.getDrawingRect(rect);
                    scrollView.offsetDescendantRectToMyCoords(view, rect);
                    int targetY = Math.max(0, rect.top - (scrollView.getHeight() / 4));
                    scrollView.scrollTo(0, targetY);
                    uiController.loopMainThreadUntilIdle();
                    return;
                }
                Rect rect = new Rect();
                view.getDrawingRect(rect);
                view.requestRectangleOnScreen(rect, true);
                uiController.loopMainThreadUntilIdle();
            }
        };
    }
}
