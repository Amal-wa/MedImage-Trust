package tn.medimagetrust.store;

import java.util.Arrays;
import java.util.Optional;

/**
 * Motif fermé d'une émission refusée (contrat : MotifEmission). Valeur SQL : {@link #code()} (CHECK de {@code
 * V6__api_metier.sql}, ApiSchemaSyncTest).
 */
public enum MotifEmission {
    IMAGE_NON_MARQUABLE("image_non_marquable"),
    MARQUAGE_ECHEC("marquage_echec"),
    CONTROLE_COPIE_ECHEC("controle_copie_echec"),
    PROTOCOLE_NON_AUTORISE("protocole_non_autorise"),
    IDENTIFIANT_RESIDUEL("identifiant_residuel"),
    ATTESTATION_ABSENTE("attestation_absente"),
    ORIGINAL_ALTERE("original_altere");

    private final String code;

    MotifEmission(String code) {
        this.code = code;
    }

    /** Valeur écrite en base et dans le contrat. */
    public String code() {
        return code;
    }

    /** Valeur de ce code ; vide si le code est inconnu (aucune exception portant la valeur reçue). */
    public static Optional<MotifEmission> fromCode(String code) {
        return Arrays.stream(values()).filter(v -> v.code.equals(code)).findFirst();
    }
}
