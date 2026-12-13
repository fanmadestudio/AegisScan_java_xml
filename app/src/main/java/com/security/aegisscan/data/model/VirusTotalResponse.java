package com.security.aegisscan.data.model;

import androidx.annotation.Nullable;

import com.google.gson.annotations.SerializedName;

/**
 * POJO untuk parsing JSON respons VirusTotal API v3 endpoint GET /api/v3/files/{hash}.
 */
public class VirusTotalResponse {

    @Nullable
    @SerializedName("data")
    private Data data;

    @Nullable
    public Data getData() {
        return data;
    }

    public static class Data {
        @Nullable
        @SerializedName("id")
        private String id;

        @Nullable
        @SerializedName("type")
        private String type;

        @Nullable
        @SerializedName("attributes")
        private Attributes attributes;

        @Nullable
        public String getId() {
            return id;
        }

        @Nullable
        public String getType() {
            return type;
        }

        @Nullable
        public Attributes getAttributes() {
            return attributes;
        }
    }

    public static class Attributes {
        @Nullable
        @SerializedName("last_analysis_stats")
        private LastAnalysisStats lastAnalysisStats;

        @Nullable
        public LastAnalysisStats getLastAnalysisStats() {
            return lastAnalysisStats;
        }
    }

    public static class LastAnalysisStats {
        @SerializedName("malicious")
        private int malicious;

        @SerializedName("suspicious")
        private int suspicious;

        @SerializedName("undetected")
        private int undetected;

        @SerializedName("harmless")
        private int harmless;

        public int getMalicious() {
            return malicious;
        }

        public int getSuspicious() {
            return suspicious;
        }

        public int getUndetected() {
            return undetected;
        }

        public int getHarmless() {
            return harmless;
        }

        public int getTotalVendors() {
            return malicious + suspicious + undetected + harmless;
        }
    }
}
