package tn.medimagetrust.common.limit;

/** Famille d'opérations comptée ensemble, par compte. {@link #code()} : valeur de {@code usage_counter.family}. */
public enum RequestFamily {
    /** Lecture : listes, détails, aperçus, suivi d'un traitement, téléchargement. */
    READ("lecture"),
    /** Import d'une image et décision sur sa RONI. */
    IMPORT("import"),
    /** Émission clinique et export de recherche. */
    EMISSION("emission"),
    /** Vérification, analyse, extraction du lien, vérification du journal. */
    CHECK("controle"),
    /** Comptes, réglages, clés. */
    ADMINISTRATION("admin");

    private final String code;

    RequestFamily(String code) {
        this.code = code;
    }

    public String code() {
        return code;
    }

    /** Requêtes acceptées par compte et par {@link UsagePolicy#WINDOW}. */
    public int limit() {
        return switch (this) {
            case READ -> UsagePolicy.READS;
            case IMPORT -> UsagePolicy.IMPORTS;
            case EMISSION -> UsagePolicy.EMISSIONS;
            case CHECK -> UsagePolicy.CHECKS;
            case ADMINISTRATION -> UsagePolicy.ADMINISTRATION;
        };
    }
}
