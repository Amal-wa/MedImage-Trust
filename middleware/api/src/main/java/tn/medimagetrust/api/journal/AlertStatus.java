package tn.medimagetrust.api.journal;

import java.util.Locale;
import java.util.Optional;

/** Statut de qualification d'une alerte (BF10). Mêmes codes que le contrat et que la table {@code alerte_qualification}. */
public enum AlertStatus {
    /** Jamais qualifiée : filtre seulement, jamais enregistré par l'API. */
    AUCUN,
    EXAMINEE,
    FAUX_POSITIVE,
    ENQUETE_OUVERTE;

    /** Code du contrat et de la base. */
    public String code() {
        return name().toLowerCase(Locale.ROOT);
    }

    /** Statut de ce code exact ; vide pour tout autre texte. */
    public static Optional<AlertStatus> of(String code) {
        for (AlertStatus s : values()) {
            if (s.code().equals(code)) {
                return Optional.of(s);
            }
        }
        return Optional.empty();
    }
}
