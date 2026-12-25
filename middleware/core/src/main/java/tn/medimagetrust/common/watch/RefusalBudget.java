package tn.medimagetrust.common.watch;

import org.hibernate.StatelessSession;
import tn.medimagetrust.common.audit.AlertPolicy;
import tn.medimagetrust.common.audit.AuditEvent;

import java.time.Instant;

/**
 * Refus écrits un par un au journal, en nombre borné par auteur et par chaîne ({@link AlertPolicy#REFUSALS_PER_AUTHOR},
 * {@link AlertPolicy#REFUSALS_PER_CHAIN}). Au-delà, un refus est compté en base, puis résumé avec les autres dans une seule
 * entrée {@code REFUSALS_SUMMARY} : aucun client, même sans compte, ne remplit le journal.
 *
 * <p>Un refus non écrit reste un refus : la requête est arrêtée dans tous les cas.</p>
 */
public final class RefusalBudget {

    private RefusalBudget() {
    }

    /**
     * Vrai pour un refus qu'un client peut provoquer à volonté. Un refus de connexion ({@code LOGIN_REFUSED}) n'en est pas : iam
     * décide avant, de la même façon que le compte existe ou non.
     */
    public static boolean covers(AuditEvent event) {
        return switch (event.type()) {
            case TOKEN_REFUSED, AUTH_TOKEN_REJECTED, ACCESS_DENIED, REAUTH_REQUIRED, MFA_FAILURE -> true;
            default -> false;
        };
    }

    /** Vrai si ce refus s'écrit au journal ; {@code session} : transaction ouverte dans le tenant de l'événement. */
    public static boolean take(StatelessSession session, AuditEvent event, Instant now) {
        String actor = AuditEvent.ANONYMOUS.equals(event.actor()) ? null : event.actor();
        return session.createNativeQuery("SELECT audit_refusal_allowed(CAST(:actor AS text), :author, :chain, "
                        + "make_interval(secs => :window), :now)", Boolean.class)
                .setParameter("actor", actor, String.class)
                .setParameter("author", AlertPolicy.REFUSALS_PER_AUTHOR)
                .setParameter("chain", AlertPolicy.REFUSALS_PER_CHAIN)
                .setParameter("window", (double) AlertPolicy.REFUSALS_WINDOW.toSeconds())
                .setParameter("now", now).getSingleResult();
    }
}
