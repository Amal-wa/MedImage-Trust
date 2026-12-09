package tn.medimagetrust.store;

import java.util.Arrays;
import java.util.Optional;

/**
 * Verdict d'une vérification (contrat : Verification.verdict). Valeur SQL : {@link #code()} (CHECK de {@code
 * V6__api_metier.sql}, ApiSchemaSyncTest).
 */
public enum Verdict {
    CONFORME("conforme"),
    NON_CONFORME("non_conforme");

    private final String code;

    Verdict(String code) {
        this.code = code;
    }

    /** Valeur écrite en base et dans le contrat. */
    public String code() {
        return code;
    }

    /** Valeur de ce code ; vide si le code est inconnu (aucune exception portant la valeur reçue). */
    public static Optional<Verdict> fromCode(String code) {
        return Arrays.stream(values()).filter(v -> v.code.equals(code)).findFirst();
    }
}
