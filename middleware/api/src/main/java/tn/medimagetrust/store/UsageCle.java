package tn.medimagetrust.store;

import java.util.Arrays;
import java.util.Optional;

/**
 * Usage d'une clé publique (contrat : UsageCle). Valeur SQL : {@link #code()} (CHECK de {@code V6__api_metier.sql},
 * ApiSchemaSyncTest).
 */
public enum UsageCle {
    SIGNATURE_W("signature_w"),
    ANCRAGE_JOURNAL("ancrage_journal");

    private final String code;

    UsageCle(String code) {
        this.code = code;
    }

    /** Valeur écrite en base et dans le contrat. */
    public String code() {
        return code;
    }

    /** Valeur de ce code ; vide si le code est inconnu (aucune exception portant la valeur reçue). */
    public static Optional<UsageCle> fromCode(String code) {
        return Arrays.stream(values()).filter(v -> v.code.equals(code)).findFirst();
    }
}
