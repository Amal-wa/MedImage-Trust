package tn.medimagetrust.api.data;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import tn.medimagetrust.api.TestPlatform;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.audit.AuditSink;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.assertEquals;

/** A2, A3, A4 : comptées dans le journal, jamais dans l'application. A4 par de vraies émissions : {@code EmissionPostgresTest}. */
@Tag("postgres")
@Tag("SEC07")
@DisplayName("PostgreSQL 18 : A2, A3 et A4 comptées en base ; redémarrage, deux instances, événements simultanés")
class ActivityAlertsPostgresTest {

    private static TestPlatform platform;

    @TempDir
    Path dir;
    private UUID site;
    private String actor;
    private final Instant start = Instant.now().truncatedTo(ChronoUnit.MILLIS).minus(Duration.ofDays(3));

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
        site = platform.bareSite();
        actor = UUID.randomUUID().toString();
    }

    private void refuse(AuditSink sink, AuditEventType type, UUID tenant, String who, Duration at) {
        sink.record(AuditEvent.of(tenant, type, who, null, AuditOutcome.FAILURE, "essai",
                Clock.fixed(start.plus(at), ZoneOffset.UTC)));
    }

    private List<String> alerts(UUID tenant) {
        return platform.trail(tenant).stream().filter(e -> e.startsWith("ALERT_RAISED")).toList();
    }

    private String occurrences(String rule) throws Exception {
        return platform.value("SELECT string_agg(occurrences::text, ',' ORDER BY seq) FROM security_alert "
                + "WHERE tenant_id = ? AND rule = ?", site, rule);
    }

    @ParameterizedTest(name = "{0} : {2} événements, un redémarrage avant le dernier")
    @CsvSource({"A2,SUSPICIOUS_FILE,3,20", "A3,EXTRACTION,3,20", "A4,RONI_REFUSED,4,400"})
    @DisplayName("Redémarrage avant l'événement qui atteint le seuil : l'alerte est levée, une seule fois, avec son compteur")
    void survivesRestart(String rule, AuditEventType type, int threshold, int minutes) throws Exception {
        AuditSink before = platform.chain();
        for (int i = 0; i < threshold - 1; i++) {
            refuse(before, type, site, actor, Duration.ofMinutes((long) minutes * i));
        }
        assertEquals(List.of(), alerts(site), "sous le seuil");
        try (TestPlatform.Instance fresh = platform.restarted()) {
            AuditSink after = platform.chain(fresh.sessions());
            refuse(after, type, site, actor, Duration.ofMinutes((long) minutes * (threshold - 1)));
            assertEquals(List.of("ALERT_RAISED " + rule + ":" + actor + " SUCCESS"), alerts(site));
            refuse(after, type, site, actor, Duration.ofMinutes((long) minutes * (threshold - 1) + 1));
        }
        assertEquals(1, alerts(site).size(), "le même cas ne lève pas une seconde alerte");
        assertEquals(String.valueOf(threshold + 1), occurrences(rule));
    }

    @ParameterizedTest(name = "{0}")
    @CsvSource({"SUSPICIOUS_FILE,3,30", "EXTRACTION,3,30", "RONI_REFUSED,4,480"})
    @DisplayName("Événements sortis de la fenêtre, d'un autre compte ou d'un autre établissement : pas d'alerte")
    void notCounted(AuditEventType type, int threshold, int minutes) throws Exception {
        AuditSink sink = platform.chain();
        UUID other = platform.bareSite();
        // Le premier sort de la fenêtre à l'instant exact du dernier.
        for (int i = 0; i < threshold; i++) {
            refuse(sink, type, site, actor, Duration.ofMinutes((long) minutes * i));
        }
        for (int i = 0; i < threshold - 1; i++) {
            refuse(sink, type, site, UUID.randomUUID().toString(), Duration.ofMinutes(minutes));
            refuse(sink, type, other, actor, Duration.ofMinutes(minutes));
        }
        assertEquals(List.of(), alerts(site));
        assertEquals(List.of(), alerts(other));
    }

    @Test
    @DisplayName("Fenêtre suivante : nouvelle alerte, nouveau compteur")
    void nextWindow() throws Exception {
        AuditSink sink = platform.chain();
        for (int hour : new int[] {0, 5}) {
            for (int i = 0; i < 3; i++) {
                refuse(sink, AuditEventType.SUSPICIOUS_FILE, site, actor, Duration.ofHours(hour).plusMinutes(i));
            }
        }
        assertEquals(2, alerts(site).size());
        assertEquals("3,3", occurrences("A2"));
    }

    @Test
    @DisplayName("Douze refus simultanés sur deux instances : une alerte, compteur exact")
    void simultaneous() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(8);
        try (TestPlatform.Instance second = platform.restarted()) {
            List<AuditSink> sinks = List.of(platform.chain(), platform.chain(second.sessions()));
            CountDownLatch go = new CountDownLatch(1);
            List<Future<?>> done = new ArrayList<>();
            for (int i = 0; i < 12; i++) {
                AuditSink sink = sinks.get(i % 2);
                done.add(pool.submit(() -> {
                    go.await();
                    refuse(sink, AuditEventType.EXTRACTION, site, actor, Duration.ZERO);
                    return null;
                }));
            }
            go.countDown();
            for (Future<?> f : done) {
                f.get();
            }
        } finally {
            pool.shutdownNow();
        }
        assertEquals(List.of("ALERT_RAISED A3:" + actor + " SUCCESS"), alerts(site));
        assertEquals("12", occurrences("A3"));
    }
}
