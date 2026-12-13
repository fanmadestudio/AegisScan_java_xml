package com.security.aegisscan.data.model;

import androidx.annotation.NonNull;
import androidx.annotation.Nullable;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Model hasil audit keamanan sistem perangkat (6 indikator lokal).
 */
public class DeviceSecurityAudit {

    public enum Status {
        SAFE("Aman"),
        WARNING("Perhatian"),
        DANGER("Berisiko");

        private final String label;

        Status(@NonNull String label) {
            this.label = label;
        }

        @NonNull
        public String getLabel() {
            return label;
        }
    }

    public enum ActionTarget {
        NONE,
        SECURITY_SETTINGS,
        DEVELOPER_SETTINGS,
        ACCESSIBILITY_SETTINGS
    }

    public static final class CheckItem {
        @NonNull
        private final String id;
        @NonNull
        private final String title;
        @NonNull
        private final Status status;
        @NonNull
        private final String detail;
        @Nullable
        private final String actionLabel;
        @NonNull
        private final ActionTarget actionTarget;

        public CheckItem(
                @NonNull String id,
                @NonNull String title,
                @NonNull Status status,
                @NonNull String detail,
                @Nullable String actionLabel,
                @NonNull ActionTarget actionTarget
        ) {
            this.id = id;
            this.title = title;
            this.status = status;
            this.detail = detail;
            this.actionLabel = actionLabel;
            this.actionTarget = actionTarget;
        }

        @NonNull
        public String getId() {
            return id;
        }

        @NonNull
        public String getTitle() {
            return title;
        }

        @NonNull
        public Status getStatus() {
            return status;
        }

        @NonNull
        public String getDetail() {
            return detail;
        }

        @Nullable
        public String getActionLabel() {
            return actionLabel;
        }

        @NonNull
        public ActionTarget getActionTarget() {
            return actionTarget;
        }
    }

    @NonNull
    private final List<CheckItem> items;
    private final int safeCount;
    private final int warningCount;
    private final int dangerCount;
    @NonNull
    private final Status overallStatus;
    @NonNull
    private final String summaryText;

    public DeviceSecurityAudit(
            @NonNull List<CheckItem> items,
            int safeCount,
            int warningCount,
            int dangerCount,
            @NonNull Status overallStatus,
            @NonNull String summaryText
    ) {
        this.items = Collections.unmodifiableList(new ArrayList<>(items));
        this.safeCount = safeCount;
        this.warningCount = warningCount;
        this.dangerCount = dangerCount;
        this.overallStatus = overallStatus;
        this.summaryText = summaryText;
    }

    @NonNull
    public List<CheckItem> getItems() {
        return items;
    }

    public int getSafeCount() {
        return safeCount;
    }

    public int getWarningCount() {
        return warningCount;
    }

    public int getDangerCount() {
        return dangerCount;
    }

    @NonNull
    public Status getOverallStatus() {
        return overallStatus;
    }

    @NonNull
    public String getSummaryText() {
        return summaryText;
    }
}
