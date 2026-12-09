package tn.medimagetrust.store;

import java.util.Arrays;
import java.util.Optional;

/**
 * État d'une émission (contrat : EtatEmission, plus ECHEC : livraison interrompue). Valeur SQL : {@link #code()} (CHECK
 * de {@code V6__api_metier.sql}, ApiSchemaSyncTest).
 */
public enum EtatEmission {
    EN_COURS("en_cours"),
    EMISE("emise"),
    EMISE_DEGRADEE("emise_degradee"),
    ANNULEE("annulee"),
    REFUSEE("refusee"),
    ECHEC("echec");

    private final String code;

    EtatEmission(String code) {
        this.code = code;
    }

    /** Valeur écrite en base et dans le contrat. */
    public String code() {
        return code;
    }

    /** Valeur de ce code ; vide si le code est inconnu (aucune exception portant la valeur reçue). */
    public static Optional<EtatEmission> fromCode(String code) {
        return Arrays.stream(values()).filter(v -> v.code.equals(code)).findFirst();
    }
}
