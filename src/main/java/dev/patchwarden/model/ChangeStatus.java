package dev.patchwarden.model;

public enum ChangeStatus {
    ADDED, MODIFIED, REMOVED, RENAMED;

    public static ChangeStatus fromGitHub(String status) {
        if (status == null) {
            return MODIFIED;
        }
        return switch (status) {
            case "added" -> ADDED;
            case "removed" -> REMOVED;
            case "renamed" -> RENAMED;
            default -> MODIFIED;
        };
    }
}
