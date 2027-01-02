package tn.medimagetrust.api.journal;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.medimagetrust.api.TestPlatform;
import tn.medimagetrust.api.data.JobRepository_;
import tn.medimagetrust.api.data.PostgresAuditStore;
import tn.medimagetrust.api.data.ProcessingJobRow;
import tn.medimagetrust.audit.AuditEvent;
import tn.medimagetrust.audit.EventType;
import tn.medimagetrust.audit.Result;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.common.tenant.TenantIds;
import tn.medimagetrust.common.watch.ServerErrors;

import java.nio.file.Path;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/** Seuils seuls : {@code OperationsWatchTest}. Base injoignable : {@code ServerErrorsTest} (core). */
@Tag("postgres")
@Tag("SEC-R04")
@DisplayName("SEC-R04 : alertes d'exploitation dans la chaîne de la plateforme, une par cas et par heure")
class OperationsWatchPostgresTest {

    private static TestPlatform platform;

    @TempDir
    Path dir;

    @BeforeAll
    static void open() throws Exception {
        platform = new TestPlatform();
    }

    @AfterAll
    static void close() throws Exception {
        platform.close();
    }

    @BeforeEach
    void prepare() throws Exception {
        platform.reset(dir);
        platform.sql("DELETE FROM server_error_minute");
        platform.sql("DELETE FROM processing_job");
        platform.sql("DELETE FROM security_alert");
    }

    /** Horloge avancée par le test. */
    private static final class MovingClock extends Clock {
        private Instant now = Instant.now();

        @Override
        public Instant instant() {
            return now;
        }

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }
    }

    private final MovingClock clock = new MovingClock();

    /** Surveillance d'une instance d'api : ses propres connexions, rien d'autre. */
    private void watch(DataSessions sessions) {
        new OperationsWatch(new JournalService(sessions, platform.keks, new AnchorVolumes(platform.files(), name -> null), clock),
                errors(sessions), clock).run();
    }

    private void watch() {
        watch(platform.api);
    }

    private ServerErrors errors(DataSessions sessions) {
        return new ServerErrors(sessions, "api", clock, Runnable::run);
    }

    private void fail(DataSessions sessions, int times) {
        for (int i = 0; i < times; i++) {
            errors(sessions).count(i % 2 == 0 ? 500 : 503);
        }
    }

    /** Traitements créés par cette instance, comme pour une vérification ; la base date leur création. */
    private void submit(DataSessions sessions, UUID tenant, int times) {
        for (int i = 0; i < times; i++) {
            ProcessingJobRow job = new ProcessingJobRow();
            job.id = UUID.randomUUID();
            job.kind = "verification";
            job.subject = UUID.randomUUID();
            job.deadlineAt = Instant.now().plus(Duration.ofMinutes(5));
            sessions.inTransaction(tenant, s -> {
                new JobRepository_(s).insert(job);
                return null;
            });
        }
    }

    /** Alertes de cette règle, avec leur compteur. */
    private static String alerts(String rule) throws Exception {
        return platform.value("SELECT string_agg(l.resource || '=' || a.occurrences, ',' ORDER BY a.seq) FROM security_alert a "
                + "JOIN audit_log l ON l.tenant_id = a.tenant_id AND l.seq = a.seq WHERE a.tenant_id = ? AND a.rule = ?",
                TenantIds.PLATFORM, rule);
    }

    @Test
    @DisplayName("SEC-R04 : cinq réponses 5xx en cinq minutes : une alerte, son compteur avance chaque minute ; une autre après une heure")
    void serverErrors() throws Exception {
        fail(platform.api, 4);
        errors(platform.api).count(404);
        new ServerErrors(platform.api, "iam", clock, Runnable::run).count(500);
        watch();
        assertNull(alerts("SERVER_ERRORS"), "quatre erreurs d'api, une d'iam");
        clock.now = clock.now.plus(Duration.ofMinutes(4));
        fail(platform.api, 1);
        watch();
        watch();
        assertEquals("SERVER_ERRORS:api.5=2", alerts("SERVER_ERRORS"));
        clock.now = clock.now.plus(Duration.ofMinutes(61));
        watch();
        assertEquals("SERVER_ERRORS:api.5=2", alerts("SERVER_ERRORS"), "erreurs passées : rien de plus");
        fail(platform.api, 6);
        watch();
        assertEquals("SERVER_ERRORS:api.5=2,SERVER_ERRORS:api.6=1", alerts("SERVER_ERRORS"));
        assertEquals("1", platform.value("SELECT count(*) FROM server_error_minute WHERE application = 'api'"), "minutes passées retirées");
    }

    @Test
    @DisplayName("SEC-R04 : réponses 5xx : un redémarrage n'efface pas le décompte")
    void serverErrorsSurviveRestart() throws Exception {
        try (TestPlatform.Instance before = platform.restarted()) {
            fail(before.sessions(), 4);
            watch(before.sessions());
            assertNull(alerts("SERVER_ERRORS"));
        }
        try (TestPlatform.Instance after = platform.restarted()) {
            fail(after.sessions(), 1);
            watch(after.sessions());
        }
        assertEquals("SERVER_ERRORS:api.5=1", alerts("SERVER_ERRORS"));
    }

    @Test
    @DisplayName("SEC-R04 : réponses 5xx : deux instances comptent ensemble, sans erreur perdue, et lèvent une seule alerte")
    void serverErrorsOfTwoInstances() throws Exception {
        try (TestPlatform.Instance other = platform.restarted(); ExecutorService clients = Executors.newFixedThreadPool(6)) {
            List<Future<?>> sent = new ArrayList<>();
            for (int i = 0; i < 6; i++) {
                DataSessions instance = i % 2 == 0 ? platform.api : other.sessions();
                sent.add(clients.submit(() -> fail(instance, 5)));
            }
            for (Future<?> f : sent) {
                f.get(30, TimeUnit.SECONDS);
            }
            watch();
            watch(other.sessions());
        }
        assertEquals("SERVER_ERRORS:api.30=2", alerts("SERVER_ERRORS"));
    }

    @Test
    @DisplayName("SEC-R04 : 20 traitements en cours créés il y a plus de deux minutes, tous établissements confondus : alerte")
    void saturatedQueue() throws Exception {
        UUID one = platform.site();
        UUID two = platform.site();
        submit(platform.api, one, 12);
        submit(platform.api, two, 10);
        // Ni un traitement fini ni un traitement hors délai, laissé par un arrêt, n'est en cours.
        platform.sql("UPDATE processing_job SET state = 'termine', finished_at = now() WHERE id IN (SELECT id FROM processing_job LIMIT 1)");
        platform.sql("UPDATE processing_job SET created_at = now() - interval '9 minutes', deadline_at = now() - interval '4 minutes' "
                + "WHERE id IN (SELECT id FROM processing_job WHERE state = 'en_cours' LIMIT 1)");
        platform.sql("UPDATE processing_job SET created_at = ? WHERE state = 'en_cours' AND deadline_at > now()", Timestamp.from(clock.now));
        clock.now = clock.now.plus(Duration.ofMinutes(2));
        watch();
        assertNull(alerts("QUEUE_SATURATED"), "deux minutes exactement");
        clock.now = clock.now.plusSeconds(1);
        watch();
        assertEquals("QUEUE_SATURATED:imagerie.20=1", alerts("QUEUE_SATURATED"));
        platform.sql("UPDATE processing_job SET state = 'termine', finished_at = now() WHERE id IN "
                + "(SELECT id FROM processing_job WHERE state = 'en_cours' AND deadline_at > now() LIMIT 1)");
        watch();
        assertEquals("QUEUE_SATURATED:imagerie.20=1", alerts("QUEUE_SATURATED"), "19 traitements : rien de plus");
    }

    @Test
    @DisplayName("SEC-R04 : file saturée : vue aussi par l'instance redémarrée")
    void saturatedQueueSurvivesRestart() throws Exception {
        UUID tenant = platform.site();
        try (TestPlatform.Instance before = platform.restarted()) {
            submit(before.sessions(), tenant, 20);
            watch(before.sessions());
            assertNull(alerts("QUEUE_SATURATED"));
        }
        clock.now = Instant.now().plus(Duration.ofMinutes(2)).plusSeconds(1);
        try (TestPlatform.Instance after = platform.restarted()) {
            watch(after.sessions());
        }
        assertEquals("QUEUE_SATURATED:imagerie.20=1", alerts("QUEUE_SATURATED"));
    }

    @Test
    @DisplayName("SEC-R04 : file saturée : les traitements de deux instances comptent ensemble, une seule alerte")
    void saturatedQueueOfTwoInstances() throws Exception {
        UUID tenant = platform.site();
        try (TestPlatform.Instance other = platform.restarted()) {
            submit(platform.api, tenant, 10);
            submit(other.sessions(), tenant, 10);
            clock.now = Instant.now().plus(Duration.ofMinutes(2)).plusSeconds(1);
            watch();
            watch(other.sessions());
        }
        assertEquals("QUEUE_SATURATED:imagerie.20=2", alerts("QUEUE_SATURATED"));
    }

    @Test
    @DisplayName("SEC-R04 : fichiers rejetés comptés dans tous les établissements ; aucun identifiant d'établissement dans l'alerte")
    void rejections() throws Exception {
        UUID one = platform.bareSite();
        UUID two = platform.bareSite();
        for (int i = 0; i < 9; i++) {
            reject(i % 2 == 0 ? one : two);
        }
        watch();
        assertNull(alerts("REJECTIONS_SURGE"));
        reject(two);
        watch();
        assertEquals("REJECTIONS_SURGE:imports.10=1", alerts("REJECTIONS_SURGE"));
        clock.now = clock.now.plus(Duration.ofMinutes(16));
        watch();
        assertEquals("REJECTIONS_SURGE:imports.10=1", alerts("REJECTIONS_SURGE"), "quart d'heure suivant : rien");
    }

    private void reject(UUID tenant) {
        new PostgresAuditStore(platform.api, tenant).appendNext(new AuditEvent(clock.now, EventType.FILE_REJECTED,
                UUID.randomUUID().toString(), "IMPORT:essai", Result.FAILURE, "corr-1"));
    }
}
