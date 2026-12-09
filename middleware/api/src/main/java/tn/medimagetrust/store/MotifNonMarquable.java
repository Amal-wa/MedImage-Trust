package tn.medimagetrust.store;

import java.util.Arrays;
import java.util.Optional;

/**
 * Motif fermé d'une image non marquable (contrat : MotifNonMarquable). Valeur SQL : {@link #code()} (CHECK de {@code
 * V6__api_metier.sql}, ApiSchemaSyncTest).
 */
public enum MotifNonMarquable {
    PROFIL_NON_PRIS_EN_CHARGE("profil_non_pris_en_charge"),
    ANNOTATION_INCRUSTEE("annotation_incrustee"),
    OVERLAY_PRESENT("overlay_present"),
    CAPACITE_INSUFFISANTE("capacite_insuffisante"),
    ROI_INSUFFISANTE("roi_insuffisante"),
    RONI_REFUSEE("roni_refusee"),
    CONTROLE_COPIE_ECHEC("controle_copie_echec");

    private final String code;

    MotifNonMarquable(String code) {
        this.code = code;
    }

    /** Valeur écrite en base et dans le contrat. */
    public String code() {
        return code;
    }

    /** Valeur de ce code ; vide si le code est inconnu (aucune exception portant la valeur reçue). */
    public static Optional<MotifNonMarquable> fromCode(String code) {
        return Arrays.stream(values()).filter(v -> v.code.equals(code)).findFirst();
    }
}
