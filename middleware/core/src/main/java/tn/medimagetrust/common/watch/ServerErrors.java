package tn.medimagetrust.common.watch;

import tn.medimagetrust.common.audit.AlertPolicy;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.common.log.Correlation;
import tn.medimagetrust.common.log.SafeLog;
import tn.medimagetrust.common.tenant.TenantIds;

import java.time.Clock;
import java.time.Instant;
import java.util.Objects;
import java.util.Queue;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.Executor;
import java.util.concurrent.Semaphore;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Réponses 5xx d'une application, 503 « occupé » compris, comptées en base par minute ({@code server_error_add}, V20 ; SEC-R04) :
 * aucun compteur dans l'instance, un redémarrage ne remet rien à zéro et deux instances comptent ensemble. Ni adresse, ni compte,
 * ni chemin.
 *
 * <p><b>L'appelant n'attend jamais la base.</b> L'écriture est confiée à l'exécuteur du serveur, une à la fois : une connexion au
 * plus. {@value #PLACES} erreurs au plus attendent leur écriture ; au-delà, l'erreur va seulement dans le journal du serveur.</p>
 */
public final class ServerErrors {

    /** Erreurs en attente d'écriture, celle en cours comprise. */
    static final int PLACES = 32;

    /** Erreur à écrire, à la minute où elle a eu lieu. */
    private record Failure(int status, Instant at, String correlation) {
    }

    private final Executor executor;
    private final Semaphore places = new Semaphore(PLACES);
    private final Queue<Failure> waiting = new ConcurrentLinkedQueue<>();
    private final AtomicBoolean writing = new AtomicBoolean();
    private final DataSessions sessions;
    private final String application;
    private final Clock clock;

    /**
     * @param application {@code api} ou {@code iam}
     * @param executor    fils du serveur, hors de la requête
     */
    public ServerErrors(DataSessions sessions, String application, Clock clock, Executor executor) {
        this.executor = Objects.requireNonNull(executor, "exécuteur");
        this.sessions = Objects.requireNonNull(sessions, "sessions");
        this.application = Objects.requireNonNull(application, "application");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /**
     * Compte cette réponse si c'est une erreur du serveur, sans attendre la base ni lever d'exception. Base injoignable, ou trop
     * d'erreurs en attente : l'erreur est dans le journal du serveur seulement, et l'appelant reçoit la réponse prévue.
     */
    public void count(int status) {
        if (status < 500) {
            return;
        }
        if (!places.tryAcquire()) {
            SafeLog.error("Réponse {0} de {1} non comptée en base (trop d'erreurs en attente)", status, application);
            return;
        }
        waiting.add(new Failure(status, clock.instant(), Correlation.current()));
        start();
    }

    /** Lance l'écriture si elle n'est pas déjà en cours. */
    private void start() {
        if (!writing.compareAndSet(false, true)) {
            return;
        }
        try {
            executor.execute(this::drain);
        } catch (RuntimeException e) {
            // Exécuteur plein ou arrêté : rien ne reste en attente.
            discard(e);
            stop();
        }
    }

    /** Fin de l'écriture ; une erreur ajoutée juste avant relance tout de suite. */
    private void stop() {
        writing.set(false);
        if (!waiting.isEmpty()) {
            start();
        }
    }

    private void drain() {
        try {
            for (Failure f = waiting.poll(); f != null; f = waiting.poll()) {
                try {
                    write(f);
                } finally {
                    places.release();
                }
            }
        } finally {
            stop();
        }
    }

    private void discard(RuntimeException cause) {
        for (Failure f = waiting.poll(); f != null; f = waiting.poll()) {
            places.release();
            notCounted(f, cause);
        }
    }

    private void write(Failure f) {
        try {
            sessions.inTransaction(TenantIds.PLATFORM, s -> s.createNativeQuery(
                            "SELECT 1 FROM (SELECT server_error_add(:application, make_interval(secs => :kept), :now)) AS compte", Integer.class)
                    .setParameter("application", application)
                    .setParameter("kept", (double) AlertPolicy.SERVER_ERRORS_KEPT.toSeconds())
                    .setParameter("now", f.at()).getSingleResult());
        } catch (RuntimeException e) {
            notCounted(f, e);
        }
    }

    /** Une ligne, avec la corrélation de la requête d'origine. */
    private void notCounted(Failure f, RuntimeException cause) {
        String before = Correlation.current();
        correlate(f.correlation());
        try {
            SafeLog.error("Réponse {0} de {1} non comptée en base ({2})", f.status(), application, cause.getClass().getSimpleName());
        } finally {
            correlate(before);
        }
    }

    private static void correlate(String id) {
        if (Correlation.NONE.equals(id)) {
            Correlation.clear();
        } else {
            Correlation.set(id);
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
