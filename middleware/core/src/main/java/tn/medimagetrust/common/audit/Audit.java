package tn.medimagetrust.common.audit;

import tn.medimagetrust.common.log.SafeLog;

import java.util.Optional;

/** Écriture d'un événement avec échec fermé : renvoie faux si l'événement n'a pas été écrit. */
public final class Audit {

    private Audit() {
    }

    /**
     * Écrit l'événement dans le destinataire, s'il existe.
     *
     * @return vrai seulement si l'écriture a réussi ; faux si aucun destinataire n'est disponible ou s'il a échoué
     */
    public static boolean record(Optional<AuditSink> sink, AuditEvent event) {
        if (sink == null || sink.isEmpty()) {
            SafeLog.error("Journal d'audit indisponible : événement {0} non écrit, requête refusée", event.type());
            return false;
        }
        try {
            sink.get().record(event);
            return true;
        } catch (RuntimeException e) {
            SafeLog.errorWithCause("Écriture d'audit impossible : événement {0}, requête refusée", e, event.type());
            return false;
        }
    }
}
