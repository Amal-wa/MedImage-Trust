package tn.medimagetrust.api.journal;

import jakarta.annotation.PreDestroy;
import jakarta.annotation.Resource;
import jakarta.enterprise.concurrent.ManagedScheduledExecutorService;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.enterprise.event.Startup;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import tn.medimagetrust.api.data.AuditRepository_;
import tn.medimagetrust.api.data.ImageRepository_;
import tn.medimagetrust.api.data.ImageRow;
import tn.medimagetrust.api.data.Page;
import tn.medimagetrust.api.jobs.ProcessingQueue;
import tn.medimagetrust.api.keys.KekStore;
import tn.medimagetrust.api.keys.ServiceNotConfiguredException;
import tn.medimagetrust.api.keys.TenantKeyProvider;
import tn.medimagetrust.api.storage.EncryptedFileStore;
import tn.medimagetrust.api.storage.StoredDicom;
import tn.medimagetrust.audit.AlertRule;
import tn.medimagetrust.audit.AuditVerifier;
import tn.medimagetrust.audit.EventType;
import tn.medimagetrust.audit.Result;
import tn.medimagetrust.common.audit.AlertPolicy;
import tn.medimagetrust.common.audit.Audit;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.log.Correlation;
import tn.medimagetrust.common.log.SafeLog;
import tn.medimagetrust.common.tenant.TenantIds;
import tn.medimagetrust.crypto.CryptoService;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.Supplier;

/**
 * Contrôles quotidiens, dans WildFly : pour chaque établissement et pour la plateforme, vérification du journal, ancrage de
 * sa tête, relecture de tous les originaux, export hors ligne de la clé active ; puis fichiers orphelins (SEC05, SEC09).
 *
 * <p>Passage toutes les heures ; chaque contrôle n'est fait qu'une fois par jour (UTC), d'après le journal lui-même. Un
 * arrêt du serveur ne fait donc que retarder un contrôle, et un contrôle en échec est retenté l'heure suivante. Plus de
 * 26 h sans vérification : alerte {@code VERIFICATION_STALE} ; plus de 30 jours sans essai de restauration : alerte
 * {@code RESTORE_TEST_STALE} (SEC-R04).</p>
 *
 * <p>Un établissement en panne n'arrête pas les autres. Les originaux sont lus un par un, chacun dans une place de calcul
 * partagée avec les émissions : ni la mémoire ni les traitements des utilisateurs n'en souffrent.</p>
 */
@ApplicationScoped
public class DailyChecks {

    /** Propriété système facultative : délai du premier passage après le démarrage, en secondes. */
    public static final String DELAY_PROPERTY = "medimage.daily-checks.delay-seconds";
    private static final long DEFAULT_DELAY_SECONDS = 600;
    private static final long PERIOD_SECONDS = 3_600;
    /** Un fichier plus récent n'est jamais dit orphelin : sa ligne est écrite après lui, à la fin de l'import. */
    static final Duration ORPHAN_AGE = Duration.ofHours(24);
    /** Nouveaux orphelins inscrits par jour, un par entrée ; le nombre total est toujours donné. */
    static final int MAX_NEW_ORPHANS = 100;

    private final Clock clock;
    private final Supplier<Optional<AuditSink>> givenAudit;

    @Resource
    ManagedScheduledExecutorService scheduler;
    @Inject
    JournalService journal;
    @Inject
    KekStore keks;
    @Inject
    EncryptedFileStore files;
    @Inject
    ProcessingQueue queue;
    @Inject
    Instance<AuditSink> auditSinks;

    private volatile Future<?> planned;

    /** Bean CDI. */
    public DailyChecks() {
        this.clock = Clock.systemUTC();
        this.givenAudit = null;
    }

    /** Dépendances données (tests). */
    public DailyChecks(JournalService journal, KekStore keks, EncryptedFileStore files, ProcessingQueue queue,
                       AuditSink audit, Clock clock) {
        this.journal = Objects.requireNonNull(journal, "journal");
        this.keks = Objects.requireNonNull(keks, "magasin");
        this.files = Objects.requireNonNull(files, "fichiers");
        this.queue = Objects.requireNonNull(queue, "file");
        this.givenAudit = () -> Optional.ofNullable(audit);
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    void onStart(@Observes Startup event) {
        planned = scheduler.scheduleWithFixedDelay(this::run, Math.max(1, Long.getLong(DELAY_PROPERTY, DEFAULT_DELAY_SECONDS)),
                PERIOD_SECONDS, TimeUnit.SECONDS);
    }

    @PreDestroy
    void stop() {
        Future<?> p = planned;
        if (p != null) {
            p.cancel(true);
        }
    }

    /** Un passage : ce qui reste à faire aujourd'hui, pour chaque établissement. Ne lève aucune exception. */
    public void run() {
        List<UUID> tenants;
        try {
            tenants = journal.sessions().inTransaction(TenantIds.PLATFORM, s -> new AuditRepository_(s).chainTenants());
        } catch (RuntimeException e) {
            SafeLog.error("Contrôles quotidiens impossibles ({0})", e.getClass().getSimpleName());
            return;
        }
        for (UUID tenant : tenants) {
            if (Thread.currentThread().isInterrupted()) {
                return; // arrêt de l'application : la suite au prochain démarrage
            }
            Correlation.set(Correlation.newId());
            try {
                check(() -> journal(tenant));
                check(() -> originals(tenant));
                check(() -> exports(tenant));
            } finally {
                Correlation.clear();
            }
        }
        Correlation.set(Correlation.newId());
        try {
            check(this::orphans);
            check(this::restoreTest);
        } finally {
            Correlation.clear();
        }
    }

    /** Un contrôle en échec n'empêche pas les suivants ; il est retenté au prochain passage. */
    private static void check(Runnable work) {
        try {
            work.run();
        } catch (RuntimeException e) {
            SafeLog.error("Contrôle quotidien en échec ({0})", e.getClass().getSimpleName());
        }
    }

    // ---------------------------------------------------------------------------------------------- journal

    private void journal(UUID tenant) {
        Optional<Instant> started = journal.started(tenant);
        if (started.isEmpty()) {
            return; // chaîne vide : rien à vérifier ni à ancrer
        }
        try {
            if (journal.halfAnchored(tenant)) {
                // Arrêt entre les deux volumes aujourd'hui : la copie est complétée, puis tout est vérifié.
                journal.anchor(tenant);
            }
        } catch (RuntimeException e) {
            SafeLog.error("Volume d'ancrage inutilisable ({0})", e.getClass().getSimpleName());
            journal.raise(tenant, AlertRule.ANCHOR_FAILURE);
        }
        boolean anchored = anchored(tenant);
        if (!anchored && !journal.anchorable(tenant)) {
            // Ni clé d'établissement ni clé de plateforme : dit chaque jour, sans relire toute la chaîne chaque heure.
            journal.raise(tenant, AlertRule.ANCHOR_FAILURE);
            anchored = true;
        }
        if (due(tenant, EventType.CHAIN_VERIFIED) || !anchored) {
            try {
                // La chaîne est toujours vérifiée juste avant d'être ancrée.
                if (journal.verify(tenant, JournalService.SYSTEM).ok() && !anchored) {
                    journal.anchor(tenant);
                }
            } catch (RuntimeException e) {
                SafeLog.error("Vérification ou ancrage du journal en échec ({0})", e.getClass().getSimpleName());
            }
        }
        Instant last = journal.last(tenant, EventType.CHAIN_VERIFIED).orElse(started.get());
        if (last.isBefore(clock.instant().minus(AuditVerifier.MAX_VERIFICATION_AGE))) {
            journal.raise(tenant, AlertRule.VERIFICATION_STALE);
        }
    }

    /** Volume illisible : ancrage à faire, dont l'échec lèvera l'alerte. */
    private boolean anchored(UUID tenant) {
        try {
            return journal.anchoredToday(tenant);
        } catch (RuntimeException e) {
            return false;
        }
    }

    // ---------------------------------------------------------------------------------------------- originaux

    /** Relit chaque original et le compare à son empreinte ; un écart est inscrit au journal (alerte A6). */
    private void originals(UUID tenant) {
        if (!due(tenant, EventType.ORIGINALS_CHECKED)) {
            return;
        }
        CryptoService crypto = new CryptoService(new TenantKeyProvider(journal.sessions(), tenant, keks));
        long checked = 0;
        long altered = 0;
        boolean complete = true;
        Optional<Page.Position> next = Optional.of(Page.Position.START);
        while (next.isPresent() && complete) {
            Page.Position from = next.get();
            Page<ImageRow> page = journal.sessions().inTransaction(tenant,
                    s -> new ImageRepository_(s).page(from, Page.MAX_SIZE));
            for (ImageRow row : page.rows()) {
                if (Thread.currentThread().isInterrupted()) {
                    return;
                }
                try {
                    queue.compute(() -> StoredDicom.bytes(files, crypto, row.kekKid, row.fileId, row.sha256));
                } catch (StoredDicom.AlteredException e) {
                    altered++;
                    record(AuditEvent.of(tenant, AuditEventType.INTEGRITY_FAILURE, JournalService.ORIGINALS, row.id.toString(),
                            AuditOutcome.FAILURE, "original", clock));
                } catch (ServiceNotConfiguredException e) {
                    // KEK absente du magasin : aucun original de ce kid n'est contrôlable. Dit une fois, puis arrêt.
                    record(AuditEvent.of(tenant, AuditEventType.SERVICE_NOT_CONFIGURED, JournalService.ORIGINALS, null,
                            AuditOutcome.FAILURE, e.missing().code(), clock));
                    complete = false;
                    break;
                }
                checked++;
            }
            next = page.next();
        }
        if (checked == 0 && complete) {
            return; // aucun original : rien à inscrire chaque jour
        }
        journal.write(tenant, EventType.ORIGINALS_CHECKED, JournalService.ORIGINALS, "originals:" + checked + "." + altered,
                complete && altered == 0 ? Result.SUCCESS : Result.FAILURE);
    }

    // ---------------------------------------------------------------------------------------------- exports des clés

    /** Une clé active sans export hors ligne : alerte chaque jour, jusqu'à {@code api-admin.sh key-export}. */
    private void exports(UUID tenant) {
        if (journal.exportMissing(tenant)) {
            journal.raise(tenant, AlertRule.KEY_NOT_EXPORTED);
        }
    }

    // ---------------------------------------------------------------------------------------------- fichiers orphelins

    /**
     * Compte les fichiers chiffrés qu'aucune ligne ne désigne et inscrit chaque nouveau dans la chaîne de la plateforme : un
     * fichier ne dit pas à quel établissement il est. <b>Rien n'est supprimé</b> : après la restauration d'une base trop
     * ancienne, un orphelin est peut-être le seul exemplaire d'un original.
     */
    private void orphans() {
        if (!due(TenantIds.PLATFORM, EventType.ORPHANS_CHECKED)) {
            return;
        }
        long[] seen = new long[3]; // contrôlés, orphelins, inscrits aujourd'hui
        files.olderThan(clock.instant().minus(ORPHAN_AGE), batch -> {
            if (Thread.currentThread().isInterrupted()) {
                throw new IllegalStateException("Arrêt de l'application");
            }
            List<UUID> orphans = journal.sessions().inTransaction(TenantIds.PLATFORM,
                    s -> new ImageRepository_(s).orphanFiles(batch));
            seen[0] += batch.size();
            seen[1] += orphans.size();
            for (UUID file : orphans) {
                if (seen[2] < MAX_NEW_ORPHANS && journal.orphan(file)) {
                    seen[2]++;
                    SafeLog.warn("Fichier chiffré orphelin : {0}", file);
                }
            }
        });
        if (seen[0] == 0) {
            return; // aucun fichier : rien à inscrire chaque jour
        }
        if (seen[1] > 0) {
            journal.raise(TenantIds.PLATFORM, AlertRule.ORPHAN_FILES);
        }
        journal.write(TenantIds.PLATFORM, EventType.ORPHANS_CHECKED, JournalService.ORPHANS,
                "orphans:" + seen[0] + "." + seen[1], seen[1] == 0 ? Result.SUCCESS : Result.FAILURE);
    }

    // ---------------------------------------------------------------------------------------------- essai de restauration

    /** Aucun essai déclaré ({@code api-admin.sh restore-tested}) depuis trop longtemps, ou depuis l'installation : alerte. */
    private void restoreTest() {
        journal.last(TenantIds.PLATFORM, EventType.RESTORE_TESTED).or(() -> journal.started(TenantIds.PLATFORM))
                .filter(at -> at.isBefore(clock.instant().minus(AlertPolicy.RESTORE_TEST_AGE)))
                .ifPresent(at -> journal.raise(TenantIds.PLATFORM, AlertRule.RESTORE_TEST_STALE));
    }

    // ---------------------------------------------------------------------------------------------- aides

    /** Vrai si ce contrôle n'a pas encore été inscrit aujourd'hui (UTC). */
    private boolean due(UUID tenant, EventType type) {
        return journal.last(tenant, type).map(at -> at.atZone(ZoneOffset.UTC).toLocalDate())
                .filter(journal.today()::equals).isEmpty();
    }

    private void record(AuditEvent event) {
        if (!Audit.record(audit(), event)) {
            throw new IllegalStateException("Journal d'audit indisponible");
        }
    }

    private Optional<AuditSink> audit() {
        if (givenAudit != null) {
            return givenAudit.get();
        }
        return auditSinks.isResolvable() ? Optional.of(auditSinks.get()) : Optional.empty();
    }
}
