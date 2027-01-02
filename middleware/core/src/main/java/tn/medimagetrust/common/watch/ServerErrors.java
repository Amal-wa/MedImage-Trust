package tn.medimagetrust.common.watch;

import tn.medimagetrust.common.audit.AlertPolicy;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.common.log.SafeLog;
import tn.medimagetrust.common.tenant.TenantIds;

import java.time.Clock;
import java.time.Instant;
import java.util.Objects;

/**
 * Réponses 5xx d'une application, 503 « occupé » compris, comptées en base par minute ({@code server_error_add}, V20 ; SEC-R04) :
 * aucune donnée dans l'instance, un redémarrage ne remet rien à zéro et deux instances comptent ensemble. Ni adresse, ni compte,
 * ni chemin.
 */
public final class ServerErrors {

    private final DataSessions sessions;
    private final String application;
    private final Clock clock;

    /** @param application {@code api} ou {@code iam} */
    public ServerErrors(DataSessions sessions, String application, Clock clock) {
        this.sessions = Objects.requireNonNull(sessions, "sessions");
        this.application = Objects.requireNonNull(application, "application");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /**
     * Compte cette réponse si c'est une erreur du serveur. Ne lève aucune exception : base injoignable, l'erreur est dans le journal
     * du serveur seulement, et l'appelant reçoit la réponse prévue.
     */
    public void count(int status) {
        if (status < 500) {
            return;
        }
        try {
            sessions.inTransaction(TenantIds.PLATFORM, s -> s.createNativeQuery(
                            "SELECT 1 FROM (SELECT server_error_add(:application, make_interval(secs => :kept), :now)) AS compte", Integer.class)
                    .setParameter("application", application)
                    .setParameter("kept", (double) AlertPolicy.SERVER_ERRORS_KEPT.toSeconds())
                    .setParameter("now", clock.instant()).getSingleResult());
        } catch (RuntimeException e) {
            SafeLog.error("Réponse {0} de {1} non comptée en base ({2})", status, application, e.getClass().getSimpleName());
        }
    }

    /** Lève {@code SERVER_ERRORS} dans la chaîne de la plateforme à partir de {@link AlertPolicy#SERVER_ERRORS} erreurs. */
    public void watch() {
        Instant now = clock.instant();
        int errors = sessions.inTransaction(TenantIds.PLATFORM, s -> {
            int found = s.createNativeQuery("SELECT server_error_count(:application, make_interval(secs => :window), :now)", Integer.class)
                    .setParameter("application", application)
                    .setParameter("window", (double) AlertPolicy.SERVER_ERRORS_WINDOW.toSeconds())
                    .setParameter("now", now).getSingleResult();
            if (found >= AlertPolicy.SERVER_ERRORS) {
                SecurityAlerts.raise(s, "SERVER_ERRORS", application, application + "." + found, 1, now);
            }
            return found;
        });
        if (errors >= AlertPolicy.SERVER_ERRORS) {
            SafeLog.error("Réponses 5xx de {0} : {1} en {2} minutes", application, errors, AlertPolicy.SERVER_ERRORS_WINDOW.toMinutes());
        }
    }
}
