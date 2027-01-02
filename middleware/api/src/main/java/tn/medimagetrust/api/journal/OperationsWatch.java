package tn.medimagetrust.api.journal;

import jakarta.annotation.PreDestroy;
import jakarta.annotation.Resource;
import jakarta.enterprise.concurrent.ManagedScheduledExecutorService;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.enterprise.event.Startup;
import jakarta.inject.Inject;
import tn.medimagetrust.api.data.AuditRepository_;
import tn.medimagetrust.api.data.JobRepository_;
import tn.medimagetrust.audit.AlertRule;
import tn.medimagetrust.audit.EventType;
import tn.medimagetrust.common.audit.AlertPolicy;
import tn.medimagetrust.common.log.SafeLog;
import tn.medimagetrust.common.tenant.TenantIds;
import tn.medimagetrust.common.watch.SecurityAlerts;
import tn.medimagetrust.common.watch.ServerErrors;

import java.time.Clock;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

/**
 * Surveillance de l'exploitation, chaque minute (SEC-R04) : réponses 5xx, file de traitement saturée, hausse des
 * fichiers rejetés. Tout est compté en base : un redémarrage n'efface rien, deux instances comptent ensemble. La vérification du
 * journal et l'essai de restauration, lents, sont suivis par {@link DailyChecks}.
 *
 * <p>Alertes dans la chaîne de la plateforme, une par cas et par heure : elles ne concernent aucun établissement en particulier.
 * {@code api-admin.sh journal-verify} les montre, et le journal du serveur aussi.</p>
 */
@ApplicationScoped
public class OperationsWatch {

    private static final long PERIOD_SECONDS = 60;
    /** Quarts d'heure comparés au dernier. */
    private static final int PREVIOUS = (int) AlertPolicy.REJECTIONS_REFERENCE.dividedBy(AlertPolicy.REJECTIONS_WINDOW);

    private final Clock clock;

    @Resource
    ManagedScheduledExecutorService scheduler;
    @Inject
    JournalService journal;
    @Inject
    ServerErrors errors;

    private volatile Future<?> planned;

    /** Bean CDI. */
    public OperationsWatch() {
        this.clock = Clock.systemUTC();
    }

    /** Dépendances données (tests). */
    public OperationsWatch(JournalService journal, ServerErrors errors, Clock clock) {
        this.journal = Objects.requireNonNull(journal, "journal");
        this.errors = Objects.requireNonNull(errors, "erreurs");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    void onStart(@Observes Startup event) {
        planned = scheduler.scheduleWithFixedDelay(this::run, PERIOD_SECONDS, PERIOD_SECONDS, TimeUnit.SECONDS);
    }

    @PreDestroy
    void stop() {
        Future<?> p = planned;
        if (p != null) {
            p.cancel(true);
        }
    }

    /** Un passage. Ne lève aucune exception : un contrôle en échec n'arrête ni les autres ni la minuterie. */
    public void run() {
        check(errors::watch);
        check(this::queue);
        check(this::rejections);
    }

    private static void check(Runnable work) {
        try {
            work.run();
        } catch (RuntimeException e) {
            SafeLog.error("Surveillance de l'exploitation en échec ({0})", e.getClass().getSimpleName());
        }
    }

    private void queue() {
        int waiting = journal.sessions().inTransaction(TenantIds.PLATFORM,
                s -> new JobRepository_(s).waitingLongerThan(AlertPolicy.QUEUE_SATURATED_AFTER, clock.instant()));
        if (waiting >= AlertPolicy.QUEUE_SATURATED_JOBS) {
            raise(AlertRule.QUEUE_SATURATED, "imagerie", "imagerie." + waiting);
        }
    }

    /** Fichiers rejetés par quart d'heure, tous établissements confondus : le dernier, et la médiane des précédents. */
    private void rejections() {
        Instant now = clock.instant();
        long width = AlertPolicy.REJECTIONS_WINDOW.toMillis();
        long since = now.toEpochMilli() - width * (PREVIOUS + 1);
        long[] slots = new long[PREVIOUS + 1]; // 0 : le dernier quart d'heure
        List<UUID> tenants = journal.sessions().inTransaction(TenantIds.PLATFORM, s -> new AuditRepository_(s).chainTenants());
        for (UUID tenant : tenants) {
            for (long at : journal.sessions().inTransaction(tenant,
                    s -> new AuditRepository_(s).timesOf(EventType.FILE_REJECTED.name(), since))) {
                slots[(int) Math.clamp((now.toEpochMilli() - at) / width, 0, PREVIOUS)]++;
            }
        }
        if (surge(slots)) {
            raise(AlertRule.REJECTIONS_SURGE, "imports", "imports." + slots[0]);
        }
    }

    /** Vrai si la première tranche dépasse le plancher, et le facteur fois la médiane des autres. */
    static boolean surge(long[] slots) {
        long[] before = Arrays.copyOfRange(slots, 1, slots.length);
        Arrays.sort(before);
        double median = (before[(before.length - 1) / 2] + before[before.length / 2]) / 2.0;
        return slots[0] >= AlertPolicy.REJECTIONS_FLOOR && slots[0] > AlertPolicy.REJECTIONS_FACTOR * median;
    }

    private void raise(AlertRule rule, String subject, String detail) {
        SafeLog.warn("Alerte d'exploitation {0} : {1}", rule, detail);
        Instant now = clock.instant();
        journal.sessions().inTransaction(TenantIds.PLATFORM, s -> {
            SecurityAlerts.raise(s, rule.name(), subject, detail, 1, now);
            return null;
        });
    }
}
