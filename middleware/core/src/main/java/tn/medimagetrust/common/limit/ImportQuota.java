package tn.medimagetrust.common.limit;

/**
 * Quota d'import d'une journée (UTC), réglable par l'établissement dans ses bornes. Les bornes sont aussi des contraintes de
 * {@code tenant_policy} (V17) ; {@code UsagePolicySyncTest} les compare.
 */
public enum ImportQuota {
    FILES_PER_ACCOUNT("import_files_account", UsagePolicy.FILES_PER_ACCOUNT, 1, 2_000),
    FILES_PER_TENANT("import_files_tenant", UsagePolicy.FILES_PER_TENANT, 1, 20_000),
    MIB_PER_ACCOUNT("import_mib_account", UsagePolicy.MIB_PER_ACCOUNT, UsagePolicy.LARGEST_FILE_MIB, 20_480),
    MIB_PER_TENANT("import_mib_tenant", UsagePolicy.MIB_PER_TENANT, UsagePolicy.LARGEST_FILE_MIB, 204_800);

    private final String column;
    private final int standard;
    private final int min;
    private final int max;

    ImportQuota(String column, int standard, int min, int max) {
        this.column = column;
        this.standard = standard;
        this.min = min;
        this.max = max;
    }

    /** Colonne de {@code tenant_policy}. */
    public String column() {
        return column;
    }

    /** Valeur tant que l'établissement n'en a pas choisi une. */
    public int standard() {
        return standard;
    }

    public int min() {
        return min;
    }

    public int max() {
        return max;
    }

    public boolean accepts(int value) {
        return value >= min && value <= max;
    }
}
