package tn.medimagetrust.store;

import java.util.Arrays;
import java.util.Optional;

/**
 * Résultat d'une analyse de fuite (contrat : Analyse.resultat). Valeur SQL : {@link #code()} (CHECK de {@code
 * V6__api_metier.sql}, ApiSchemaSyncTest).
 */
public enum ResultatAnalyse {
    ATTRIBUE("attribue"),
    INCERTAIN("incertain"),
    IMPOSSIBLE("impossible");

    private final String code;

    ResultatAnalyse(String code) {
        this.code = code;
    }

    /** Valeur écrite en base et dans le contrat. */
    public String code() {
        return code;
    }

    /** Valeur de ce code ; vide si le code est inconnu (aucune exception portant la valeur reçue). */
    public static Optional<ResultatAnalyse> fromCode(String code) {
        return Arrays.stream(values()).filter(v -> v.code.equals(code)).findFirst();
    }
}
