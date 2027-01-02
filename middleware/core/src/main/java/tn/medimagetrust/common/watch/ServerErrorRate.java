package tn.medimagetrust.common.watch;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerResponseContext;
import jakarta.ws.rs.container.ContainerResponseFilter;
import jakarta.ws.rs.ext.Provider;
import tn.medimagetrust.common.audit.AlertPolicy;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.common.log.SafeLog;
import tn.medimagetrust.common.tenant.TenantIds;

import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.Objects;
import java.util.Optional;

/**
 * Part des réponses 5xx de cette application, 503 « occupé » compris, sur {@link AlertPolicy#SERVER_ERRORS_WINDOW} (SEC-R04).
 *
 * <p>Deux nombres par minute, en mémoire et propres à l'instance : ni adresse, ni compte, ni chemin. Un redémarrage les remet à
 * zéro ; l'alerte, elle, est dans le journal. La sonde {@code /health} n'est pas comptée : elle cacherait les erreurs.</p>
 */
@Provider
@ApplicationScoped
public class ServerErrorRate implements ContainerResponseFilter {

    /** Réponses de la fenêtre. */
    public record Rate(int errors, int total) {
    }

    private static final int MINUTES = (int) AlertPolicy.SERVER_ERRORS_WINDOW.toMinutes();

    private final Clock clock;
    private final long[] minutes = new long[MINUTES];
    private final int[] errors = new int[MINUTES];
    private final int[] totals = new int[MINUTES];

    /** Bean CDI. */
    public ServerErrorRate() {
        this(Clock.systemUTC());
    }

    /** Horloge donnée (tests). */
    public ServerErrorRate(Clock clock) {
        this.clock = Objects.requireNonNull(clock, "clock");
        Arrays.fill(minutes, Long.MIN_VALUE);
    }

    @Override
    public void filter(ContainerRequestContext request, ContainerResponseContext response) {
        if (!request.getUriInfo().getPath().replace("/", "").equals("health")) {
            count(response.getStatus());
        }
    }

    /** Compte une réponse. */
    public synchronized void count(int status) {
        long minute = clock.instant().getEpochSecond() / 60;
        int i = Math.floorMod(minute, MINUTES);
        if (minutes[i] != minute) {
            minutes[i] = minute;
            errors[i] = 0;
            totals[i] = 0;
        }
        totals[i]++;
        if (status >= 500) {
            errors[i]++;
        }
    }

    /** Réponses de la fenêtre, si les erreurs dépassent le seuil ; vide sinon. */
    public synchronized Optional<Rate> surge() {
        long oldest = clock.instant().getEpochSecond() / 60 - MINUTES + 1;
        int failed = 0;
        int all = 0;
        for (int i = 0; i < MINUTES; i++) {
            if (minutes[i] >= oldest) {
                failed += errors[i];
                all += totals[i];
            }
        }
        boolean high = failed >= AlertPolicy.SERVER_ERRORS_FLOOR && 100L * failed > (long) AlertPolicy.SERVER_ERRORS_PERCENT * all;
        return high ? Optional.of(new Rate(failed, all)) : Optional.empty();
    }

    /**
     * Lève {@code SERVER_ERRORS} dans la chaîne de la plateforme si le seuil est dépassé.
     *
     * @param application {@code api} ou {@code iam}
     */
    public void watch(DataSessions sessions, String application) {
        surge().ifPresent(rate -> {
            SafeLog.error("Réponses 5xx : {0} sur {1} en {2} minutes", rate.errors(), rate.total(), MINUTES);
            Instant now = clock.instant();
            sessions.inTransaction(TenantIds.PLATFORM, s -> {
                SecurityAlerts.raise(s, "SERVER_ERRORS", application, application + "." + rate.errors() + "." + rate.total(), 1, now);
                return null;
            });
        });
    }
}
