package tn.medimagetrust.store;

import java.util.Arrays;
import java.util.Optional;

/**
 * État d'un traitement asynchrone (contrat : EtatTraitement). Valeur SQL : {@link #code()} (CHECK de {@code
 * V6__api_metier.sql}, ApiSchemaSyncTest).
 */
public enum EtatTraitement {
    EN_COURS("en_cours"),
    TERMINE("termine"),
    ECHEC("echec");

    private final String code;

    EtatTraitement(String code) {
        this.code = code;
    }

    /** Valeur écrite en base et dans le contrat. */
    public String code() {
        return code;
    }

    /** Valeur de ce code ; vide si le code est inconnu (aucune exception portant la valeur reçue). */
    public static Optional<EtatTraitement> fromCode(String code) {
        return Arrays.stream(values()).filter(v -> v.code.equals(code)).findFirst();
    }
}
