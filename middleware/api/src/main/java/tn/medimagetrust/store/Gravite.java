package tn.medimagetrust.store;

import java.util.Arrays;
import java.util.Optional;

/**
 * Gravité d'une alerte (contrat : Alerte.gravite). Valeur SQL : {@link #code()} (CHECK de {@code V6__api_metier.sql},
 * ApiSchemaSyncTest).
 */
public enum Gravite {
    HAUTE("haute"),
    MOYENNE("moyenne"),
    BASSE("basse");

    private final String code;

    Gravite(String code) {
        this.code = code;
    }

    /** Valeur écrite en base et dans le contrat. */
    public String code() {
        return code;
    }

    /** Valeur de ce code ; vide si le code est inconnu (aucune exception portant la valeur reçue). */
    public static Optional<Gravite> fromCode(String code) {
        return Arrays.stream(values()).filter(v -> v.code.equals(code)).findFirst();
    }
}
