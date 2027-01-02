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
import tn.medimagetrust.api.images.ImageService;
import tn.medimagetrust.api.jobs.ProcessingQueue;
import tn.medimagetrust.api.rest.ImageCalls;
import tn.medimagetrust.audit.AuditEntry;
import tn.medimagetrust.audit.AuditEvent;
import tn.medimagetrust.audit.EventType;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.dicom.DicomPipelineSupport;
import tn.medimagetrust.embedding.Photometric;
import tn.medimagetrust.embedding.PixelImage;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Tag("postgres")
@Tag("SEC01")
@DisplayName("SEC01 : chaque opération attribuée à son auteur")
class AttributionPostgresTest {

    private static final int EACH = 10;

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

    private static Map<String, Long> actors(List<AuditEvent> events, EventType type) {
        return events.stream().filter(e -> e.type() == type).collect(Collectors.groupingBy(AuditEvent::actor, Collectors.counting()));
    }

    @Test
    @DisplayName("T-SEC01 SEC01 : deux comptes et un service, dix opérations chacun, entrelacées : le bon auteur partout, aucune entrée sans auteur")
    void twoAccountsAndOneService() throws Exception {
        UUID site = platform.site();
        MedImagePrincipal one = TestPlatform.principal(site, Roles.CLINICIEN);
        MedImagePrincipal two = TestPlatform.principal(site, Roles.CLINICIEN);
        ProcessingQueue queue = new ProcessingQueue(Runnable::run);
        ImageCalls http = new ImageCalls(new ImageService(platform.api, platform.keks, platform.files(), queue, platform.chain(),
                Clock.systemUTC()), queue, platform.chain());
        byte[] file = DicomPipelineSupport.fichier(
                PixelImage.fromInts(64, 64, 12, Photometric.MONOCHROME2, new int[64 * 64], false, false));
        for (int i = 0; i < EACH; i++) {
            assertEquals(201, http.as(one).post(file).getStatus());
            assertEquals(201, http.as(two).post(file).getStatus());
            Clock day = Clock.offset(Clock.systemUTC(), Duration.ofDays(i));
            new DailyChecks(new JournalService(platform.api, platform.keks, new AnchorVolumes(platform.files(), name -> null), day),
                    platform.keks, platform.files(), queue, platform.chain(), day).run();
        }
        List<AuditEvent> events = new PostgresAuditStore(platform.api, site).range(1, 1000).stream().map(AuditEntry::event).toList();
        assertTrue(events.stream().noneMatch(e -> e.actor() == null || e.actor().isBlank() || e.actor().equals("anonymous")));
        assertEquals(Map.of(one.sub(), (long) EACH, two.sub(), (long) EACH), actors(events, EventType.FILE_IMPORTED));
        assertEquals(Map.of("svc-originaux", (long) EACH), actors(events, EventType.ORIGINALS_CHECKED));
        assertEquals(Map.of("system", (long) EACH), actors(events, EventType.CHAIN_VERIFIED));
        // L'auteur au journal est celui de la ligne métier de la même image.
        assertEquals(Integer.toString(2 * EACH), platform.value("SELECT count(*) FROM audit_log l JOIN image i "
                + "ON i.tenant_id = l.tenant_id AND l.resource = 'IMPORT:' || i.id AND l.actor = i.imported_by::text "
                + "WHERE l.tenant_id = ? AND l.type = 'FILE_IMPORTED'", site));
    }
}
