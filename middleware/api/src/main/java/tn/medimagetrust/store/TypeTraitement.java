package tn.medimagetrust.store;

import java.util.Arrays;
import java.util.Optional;

/**
 * Nature d'un traitement asynchrone. Valeur SQL : {@link #code()} (CHECK de {@code V6__api_metier.sql},
 * ApiSchemaSyncTest).
 */
public enum TypeTraitement {
    VERIFICATION("verification"),
    ANALYSE("analyse");

    private final String code;

    TypeTraitement(String code) {
        this.code = code;
    }

    /** Valeur écrite en base et dans le contrat. */
    public String code() {
        return code;
    }

    /** Valeur de ce code ; vide si le code est inconnu (aucune exception portant la valeur reçue). */
    public static Optional<TypeTraitement> fromCode(String code) {
        return Arrays.stream(values()).filter(v -> v.code.equals(code)).findFirst();
    }
}
