package tn.medimagetrust.api.emission;

/** Émission refusée avant tout traitement (409) : rien n'a été créé. */
public final class EmissionRefusedException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    /** Motif, liste fermée. */
    public enum Reason {
        /** RONI pas encore validée, ou image non marquable sans accord explicite pour une copie non marquée. */
        STATE,
        /** La politique de l'établissement interdit le mode dégradé. */
        DEGRADED_FORBIDDEN,
        /** Texte incrusté : la politique de l'établissement interdit une copie non marquée. */
        BURNED_IN_FORBIDDEN,
        /** Texte incrusté : politique favorable, mais aucun motif donné. */
        REASON_REQUIRED,
        /** L'image a déjà le nombre maximal de destinataires. */
        RECIPIENT_LIMIT,
        /** Protocole retiré, ou habilitation retirée, pendant l'attente du traitement. */
        PROTOCOL
    }

    private final Reason reason;

    EmissionRefusedException(Reason reason) {
        super("Émission refusée", null, false, false);
        this.reason = reason;
    }

    public Reason reason() {
        return reason;
    }
}
