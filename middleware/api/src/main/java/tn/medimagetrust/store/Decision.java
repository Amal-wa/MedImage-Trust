package tn.medimagetrust.store;

import java.util.Arrays;
import java.util.Optional;

/**
 * Décision sur une RONI proposée (contrat : DecisionRoni). Valeur SQL : {@link #code()} (CHECK de {@code
 * V6__api_metier.sql}, ApiSchemaSyncTest).
 */
public enum Decision {
    VALIDER("valider"),
    REFUSER("refuser");

    private final String code;

    Decision(String code) {
        this.code = code;
    }

    /** Valeur écrite en base et dans le contrat. */
    public String code() {
        return code;
    }

    /** Valeur de ce code ; vide si le code est inconnu (aucune exception portant la valeur reçue). */
    public static Optional<Decision> fromCode(String code) {
        return Arrays.stream(values()).filter(v -> v.code.equals(code)).findFirst();
    }
}
