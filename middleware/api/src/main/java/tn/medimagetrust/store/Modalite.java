package tn.medimagetrust.store;

import java.util.Arrays;
import java.util.Optional;

/**
 * Modalités prises en charge (contrat : Modalite). Valeur SQL : {@link #code()} (CHECK de {@code V6__api_metier.sql},
 * ApiSchemaSyncTest).
 */
public enum Modalite {
    CR("CR"),
    DX("DX"),
    CT("CT"),
    MR("MR");

    private final String code;

    Modalite(String code) {
        this.code = code;
    }

    /** Valeur écrite en base et dans le contrat. */
    public String code() {
        return code;
    }

    /** Valeur de ce code ; vide si le code est inconnu (aucune exception portant la valeur reçue). */
    public static Optional<Modalite> fromCode(String code) {
        return Arrays.stream(values()).filter(v -> v.code.equals(code)).findFirst();
    }
}
