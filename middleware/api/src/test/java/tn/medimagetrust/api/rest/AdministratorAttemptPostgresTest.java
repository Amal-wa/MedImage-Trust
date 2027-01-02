package tn.medimagetrust.api.rest;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.medimagetrust.api.TestPlatform;
import tn.medimagetrust.api.journal.AnchorVolumes;
import tn.medimagetrust.api.journal.JournalSearch;
import tn.medimagetrust.api.journal.JournalService;
import tn.medimagetrust.audit.AlertRule;
import tn.medimagetrust.audit.EventType;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.Roles;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Ce qui déclenche le signalement : {@code AccessMatrixTest.administratorAttemptsAreReported}. */
@Tag("postgres")
@Tag("SEC10")
@DisplayName("SEC10 : tentatives d'un administrateur signalées au responsable sécurité")
class AdministratorAttemptPostgresTest {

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

    private static List<JournalService.RaisedAlert> alerts(UUID tenant) {
        return new JournalService(platform.api, platform.keks, new AnchorVolumes(platform.files(), name -> null), Clock.systemUTC())
                .alerts(tenant, new JournalSearch(JournalSearch.START, 100, EventType.ALERT_RAISED, AlertRule.A5, null,
                        Instant.EPOCH, Instant.parse("9999-01-01T00:00:00Z"))).rows();
    }

    @Test
    @DisplayName("SEC10 : une alerte A5 par compte et par opération, avec son compteur, dans la seule chaîne de son établissement")
    void raised() throws Exception {
        UUID site = platform.bareSite();
        UUID other = platform.bareSite();
        MedImagePrincipal admin = TestPlatform.principal(site, Roles.ADMINISTRATEUR);
        Instant now = Instant.now();
        for (int i = 0; i < 3; i++) {
            AccessMatrixFilter.attempt(platform.api, admin, "listerImages", now.plusSeconds(i));
        }
        AccessMatrixFilter.attempt(platform.api, admin, "listerCles", now);
        List<JournalService.RaisedAlert> found = alerts(site);
        assertEquals(List.of("A5:" + admin.sub() + ".listerCles", "A5:" + admin.sub() + ".listerImages"),
                found.stream().map(a -> a.row().resource).toList());
        assertEquals(List.of(1, 3), found.stream().map(a -> a.repeats().orElseThrow().occurrences()).toList());
        assertEquals(List.of(), alerts(other));
    }

    @Test
    @DisplayName("SEC10 : le nom de toute opération tient dans la ressource du journal")
    void everyOperationFits() {
        int account = UUID.randomUUID().toString().length();
        AccessMatrix.rules().forEach(r -> assertTrue("A5:".length() + account + 1 + r.operation().length() <= 64, r.operation()));
    }
}
