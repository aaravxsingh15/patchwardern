package dev.patchwarden.model;

/** How serious a finding is. The weight feeds the overall risk score. */
public enum Severity {
    INFO(0, "ℹ️"),
    LOW(3, "🔵"),
    MEDIUM(10, "🟡"),
    HIGH(25, "🟠"),
    CRITICAL(50, "🔴");

    private final int weight;
    private final String icon;

    Severity(int weight, String icon) {
        this.weight = weight;
        this.icon = icon;
    }

    public int weight() {
        return weight;
    }

    public String icon() {
        return icon;
    }
}
