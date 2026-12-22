package tn.medimagetrust.api.images;

import java.util.Objects;

/**
 * Décision d'une personne sur la RONI proposée (SEC-M02) : validation, avec attestation qu'aucun texte n'est incrusté
 * dans les pixels, ou refus avec un motif de la liste fermée.
 *
 * @param refusal motif du refus ; null pour une validation
 */
public record RoniDecision(Refusal refusal) {

    /** Motifs de refus : liste fermée, la même que celle de la base et du contrat. */
    public enum Refusal {
        ZONE_UTILE_COUVERTE,
        MASQUE_INCORRECT,
        TEXTE_INCRUSTE,
        QUALITE_INSUFFISANTE,
        AUTRE;

        /** Code du contrat et de la base. */
        public String code() {
            return name().toLowerCase(java.util.Locale.ROOT);
        }
    }

    /** Validation, avec l'attestation d'absence de texte incrusté. */
    public static RoniDecision validated() {
        return new RoniDecision(null);
    }

    public static RoniDecision refused(Refusal refusal) {
        return new RoniDecision(Objects.requireNonNull(refusal, "motif"));
    }

    public boolean accepted() {
        return refusal == null;
    }
}
