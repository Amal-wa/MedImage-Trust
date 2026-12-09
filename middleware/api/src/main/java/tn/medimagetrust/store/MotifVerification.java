package tn.medimagetrust.store;

import java.util.Arrays;
import java.util.Optional;

/**
 * Motif fermé d'une vérification (contrat : MotifVerification). Valeur SQL : {@link #code()} (CHECK de {@code
 * V6__api_metier.sql}, ApiSchemaSyncTest).
 */
public enum MotifVerification {
    PREUVE_VALIDE("preuve_valide"),
    PREUVE_ABSENTE("preuve_absente"),
    FORMAT_INVALIDE("format_invalide"),
    VERSION_INCONNUE("version_inconnue"),
    CLE_INCONNUE("cle_inconnue"),
    CLE_EXPIREE("cle_expiree"),
    CLE_REVOQUEE("cle_revoquee"),
    SIGNATURE_INVALIDE("signature_invalide"),
    MASQUE_MODIFIE("masque_modifie"),
    ROI_MODIFIEE("roi_modifiee"),
    PARTITION_S_MODIFIEE("partition_s_modifiee"),
    PROFIL_NON_PRIS_EN_CHARGE("profil_non_pris_en_charge");

    private final String code;

    MotifVerification(String code) {
        this.code = code;
    }

    /** Valeur écrite en base et dans le contrat. */
    public String code() {
        return code;
    }

    /** Valeur de ce code ; vide si le code est inconnu (aucune exception portant la valeur reçue). */
    public static Optional<MotifVerification> fromCode(String code) {
        return Arrays.stream(values()).filter(v -> v.code.equals(code)).findFirst();
    }
}
