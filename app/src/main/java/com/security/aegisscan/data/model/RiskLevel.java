package com.security.aegisscan.data.model;

/**
 * Tingkat risiko aplikasi. Urutan deklarasi dipakai untuk pengurutan (HIGH paling atas).
 */
public enum RiskLevel {
    HIGH("Tinggi"),
    MEDIUM("Sedang"),
    LOW("Aman");

    private final String label;

    RiskLevel(String label) {
        this.label = label;
    }

    public String getLabel() {
        return label;
    }
}
