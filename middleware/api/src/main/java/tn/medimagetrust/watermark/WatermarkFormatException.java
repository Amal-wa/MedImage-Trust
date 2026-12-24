package tn.medimagetrust.watermark;

/**
 * Format de W invalide. Le message est fixe et ne contient jamais de valeur (kid, octets, longueur) :
 * le détail est porté par le {@link Code}, une liste fermée.
 */
public final class WatermarkFormatException extends IllegalArgumentException {
    private static final long serialVersionUID = 1L;

    /** Raison fermée du refus de format. */
    public enum Code {
        VERSION_NON_SUPPORTEE,
        KID_HORS_PLAGE,
        LONGUEUR_INVALIDE,
        DATE_HORS_PLAGE,
        TYPE_DE_FLUX_INCONNU
    }

    private final Code code;

    public WatermarkFormatException(Code code) {
        super("Partition W invalide");
        this.code = code;
    }

    public Code code() {
        return code;
    }
}
