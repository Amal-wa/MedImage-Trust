package tn.medimagetrust.api.journal;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.medimagetrust.api.TestPlatform;
import tn.medimagetrust.api.data.PostgresAuditStore;
import tn.medimagetrust.api.jobs.ProcessingQueue;
import tn.medimagetrust.audit.AuditEvent;
import tn.medimagetrust.audit.EventType;
import tn.medimagetrust.audit.Result;
import tn.medimagetrust.common.tenant.TenantIds;
import tn.medimagetrust.common.watch.ServerErrorRate;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayDeque;
import java.util.Queue;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/** Seuils seuls : {@code OperationsWatchTest}, {@code ServerErrorRateTest} et {@code ProcessingQueueTest}. */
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
    private final Queue<Runnable> waiting = new ArrayDeque<>();
    private final ProcessingQueue queue = new ProcessingQueue(waiting::add, clock, System::nanoTime);
    private final ServerErrorRate errors = new ServerErrorRate(clock);

    private void watch() {
        new OperationsWatch(new JournalService(platform.api, platform.keks, new AnchorVolumes(platform.files(), name -> null), clock),
                queue, errors, clock).run();
    }

    /** Alertes de cette règle, avec leur compteur. */
    private static String alerts(String rule) throws Exception {
        return platform.value("SELECT string_agg(l.resource || '=' || a.occurrences, ',' ORDER BY a.seq) FROM security_alert a "
                + "JOIN audit_log l ON l.tenant_id = a.tenant_id AND l.seq = a.seq WHERE a.tenant_id = ? AND a.rule = ?",
                TenantIds.PLATFORM, rule);
    }

    @Test
    @DisplayName("SEC-R04 : plus de 2 % de réponses 5xx : une alerte, son compteur avance chaque minute ; une autre après une heure")
    void serverErrors() throws Exception {
        for (int i = 0; i < 100; i++) {
            errors.count(i < 5 ? 500 : 200);
        }
        watch();
        watch();
        assertEquals("SERVER_ERRORS:api.5.100=2", alerts("SERVER_ERRORS"));
        clock.now = clock.now.plus(Duration.ofMinutes(61));
        watch();
        assertEquals("SERVER_ERRORS:api.5.100=2", alerts("SERVER_ERRORS"), "erreurs passées : rien de plus");
        for (int i = 0; i < 6; i++) {
            errors.count(503);
        }
        watch();
        assertEquals("SERVER_ERRORS:api.5.100=2,SERVER_ERRORS:api.6.6=1", alerts("SERVER_ERRORS"));
    }

    @Test
    @DisplayName("SEC-R04 : file pleine pendant deux minutes : rien ; plus longtemps : alerte")
    void saturatedQueue() throws Exception {
        for (int i = 0; i < ProcessingQueue.QUEUED; i++) {
            queue.submit(() -> { });
        }
        clock.now = clock.now.plus(Duration.ofMinutes(2));
        watch();
        assertNull(alerts("QUEUE_SATURATED"));
        clock.now = clock.now.plusSeconds(1);
        watch();
        assertEquals("QUEUE_SATURATED:imagerie.2=1", alerts("QUEUE_SATURATED"));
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
