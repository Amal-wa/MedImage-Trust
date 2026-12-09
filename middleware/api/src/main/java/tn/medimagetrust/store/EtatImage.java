package tn.medimagetrust.store;

import java.util.Arrays;
import java.util.Optional;

/**
 * État d'une image importée (contrat : EtatImage). Valeur SQL : {@link #code()} (CHECK de {@code V6__api_metier.sql},
 * ApiSchemaSyncTest).
 */
public enum EtatImage {
    ANALYSE_EN_COURS("analyse_en_cours"),
    RONI_PROPOSEE("roni_proposee"),
    MARQUABLE("marquable"),
    NON_MARQUABLE("non_marquable");

    private final String code;

    EtatImage(String code) {
        this.code = code;
    }

    /** Valeur écrite en base et dans le contrat. */
    public String code() {
        return code;
    }

    /** Valeur de ce code ; vide si le code est inconnu (aucune exception portant la valeur reçue). */
    public static Optional<EtatImage> fromCode(String code) {
        return Arrays.stream(values()).filter(v -> v.code.equals(code)).findFirst();
    }
}
