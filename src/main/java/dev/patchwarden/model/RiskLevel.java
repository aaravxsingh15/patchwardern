package dev.patchwarden.model;

/** Overall verdict for a pull request. */
public enum RiskLevel {
    GREEN("🟢", "Low risk"),
    YELLOW("🟡", "Needs a careful look"),
    RED("🔴", "High risk: review before merging");

    private final String icon;
    private final String label;

    RiskLevel(String icon, String label) {
        this.icon = icon;
        this.label = label;
    }

    public String icon() {
        return icon;
    }

    public String label() {
        return label;
    }

    public boolean atLeast(RiskLevel other) {
        return this.ordinal() >= other.ordinal();
    }
}
