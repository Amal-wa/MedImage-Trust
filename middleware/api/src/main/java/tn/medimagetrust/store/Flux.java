package tn.medimagetrust.store;

import java.util.Arrays;
import java.util.Optional;

/**
 * Flux d'une émission (contrat : Flux). Valeur SQL : {@link #code()} (CHECK de {@code V6__api_metier.sql},
 * ApiSchemaSyncTest).
 */
public enum Flux {
    CLINIQUE("clinique"),
    RECHERCHE("recherche");

    private final String code;

    Flux(String code) {
        this.code = code;
    }

    /** Valeur écrite en base et dans le contrat. */
    public String code() {
        return code;
    }

    /** Valeur de ce code ; vide si le code est inconnu (aucune exception portant la valeur reçue). */
    public static Optional<Flux> fromCode(String code) {
        return Arrays.stream(values()).filter(v -> v.code.equals(code)).findFirst();
    }
}
