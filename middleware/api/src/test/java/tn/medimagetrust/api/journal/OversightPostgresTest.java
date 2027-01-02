package tn.medimagetrust.api.journal;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.medimagetrust.api.TestPlatform;
import tn.medimagetrust.api.data.AuditLogRow;
import tn.medimagetrust.api.data.PostgresAuditStore;
import tn.medimagetrust.api.data.SigningKeyRow;
import tn.medimagetrust.api.images.ImageService;
import tn.medimagetrust.api.jobs.ProcessingQueue;
import tn.medimagetrust.api.keys.KeyRegistryService;
import tn.medimagetrust.api.keys.KeyRegistryService.KeyConflictException;
import tn.medimagetrust.api.keys.KeyRegistryService.KeyLimitException;
import tn.medimagetrust.api.keys.NewKek;
import tn.medimagetrust.api.keys.RevocationReason;
import tn.medimagetrust.api.keys.ServiceNotConfiguredException;
import tn.medimagetrust.api.keys.TenantKeyProvider;
import tn.medimagetrust.api.policy.PolicyService;
import tn.medimagetrust.api.policy.TenantParameter;
import tn.medimagetrust.api.rest.ImageCalls;
import tn.medimagetrust.audit.AlertRule;
import tn.medimagetrust.audit.AuditChain;
import tn.medimagetrust.audit.AuditEntry;
import tn.medimagetrust.audit.AuditEvent;
import tn.medimagetrust.audit.EventType;
import tn.medimagetrust.audit.ProblemKind;
import tn.medimagetrust.audit.Result;
import tn.medimagetrust.audit.VerificationReport;
import tn.medimagetrust.common.log.Correlation;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.tenant.TenantIds;
import tn.medimagetrust.crypto.CryptoService;
import tn.medimagetrust.crypto.Ed25519;
import tn.medimagetrust.dicom.DicomPipelineSupport;
import tn.medimagetrust.embedding.PipelineSupport;

import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Journal, alertes, ancrages, contrôles quotidiens, réglages et clés, sur PostgreSQL et de vrais fichiers. */
@Tag("postgres")
@DisplayName("Surveillance : journal, ancrage et contrôles quotidiens, réglages, registre des clés")
class OversightPostgresTest {

    /** Écriture que les déclencheurs de la base refusent : simule un accès de superutilisateur. */
    private static final String FORCED = "SET session_replication_role = replica; ";

    private static TestPlatform platform;

    @TempDir
    Path dir;
    private MedImagePrincipal officer;
    private MedImagePrincipal stranger;
    private JournalService journal;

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
        officer = TestPlatform.principal(platform.site(), Roles.RESPONSABLE_SECURITE);
        stranger = TestPlatform.principal(platform.site(), Roles.RESPONSABLE_SECURITE);
        journal = at(Duration.ZERO);
    }

    @AfterEach
    void endOfRequest() {
        Correlation.clear();
    }

    private static Clock later(Duration offset) {
        return Clock.offset(Clock.systemUTC(), offset);
    }

    private JournalService at(Duration offset) {
        return new JournalService(platform.api, platform.keks, new AnchorVolumes(platform.files(), name -> null),
                later(offset));
    }

    /** Un passage des contrôles quotidiens, tant de temps après maintenant. */
    private void daily(Duration offset) {
        new DailyChecks(at(offset), platform.keks, platform.files(), new ProcessingQueue(Runnable::run), platform.chain(),
                later(offset)).run();
    }

    private static JournalSearch search(long before, int size, EventType type, AlertRule rule, String corr) {
        return new JournalSearch(before, size, type, rule, corr, Instant.EPOCH, Instant.parse("9999-01-01T00:00:00Z"));
    }

    private static PostgresAuditStore store(UUID tenant) {
        return new PostgresAuditStore(platform.api, tenant);
    }

    private static void write(UUID tenant, EventType type, String actor, String resource, String corr) {
        store(tenant).appendNext(new AuditEvent(Instant.now(), type, actor, resource, Result.SUCCESS, corr));
    }

    private static List<AuditEntry> chain(UUID tenant) {
        return store(tenant).range(1, 1000);
    }

    /** Entrées de ce type : ressource et résultat. */
    private static List<String> entries(UUID tenant, EventType type) {
        return chain(tenant).stream().map(AuditEntry::event).filter(e -> e.type() == type)
                .map(e -> e.resource() + " " + e.result()).toList();
    }

    private static List<ProblemKind> kinds(VerificationReport report) {
        return report.problems().stream().map(VerificationReport.Problem::kind).distinct().toList();
    }

    private Path anchor(String volume, UUID tenant) {
        return dir.resolve("data").resolve(volume).resolve(tenant.toString())
                .resolve("anchor-" + LocalDate.now(ZoneOffset.UTC) + ".bin");
    }

    // ------------------------------------------------------------------------------------------- lecture

    @Test
    @DisplayName("Journal : pages sans trou ni doublon, filtres exacts, chaîne d'un autre établissement invisible")
    void reading() {
        UUID tenant = officer.tid();
        for (int i = 0; i < 5; i++) {
            write(tenant, EventType.ACCESS_DENIED, "u-" + i, "op-" + i, "corr-" + i);
        }
        List<Long> read = new ArrayList<>();
        OptionalLong next = OptionalLong.of(JournalSearch.START);
        while (next.isPresent()) {
            JournalService.Entries page = journal.entries(tenant, search(next.getAsLong(), 2, null, null, null));
            assertTrue(page.rows().size() <= 2 && !page.rows().isEmpty());
            page.rows().forEach(row -> read.add(row.seq));
            next = page.next();
        }
        assertEquals(chain(tenant).stream().map(AuditEntry::seq).toList().reversed(), read);

        assertEquals(5, journal.entries(tenant, search(JournalSearch.START, 100, EventType.ACCESS_DENIED, null, null))
                .rows().size());
        List<AuditLogRow> one = journal.entries(tenant, search(JournalSearch.START, 100, null, null, "corr-3")).rows();
        assertEquals(List.of("u-3"), one.stream().map(row -> row.actor).toList());
        assertEquals(List.of(), journal.entries(tenant, new JournalSearch(JournalSearch.START, 100, null, null, null,
                Instant.EPOCH, Instant.parse("2020-01-01T00:00:00Z"))).rows());
        assertEquals(List.of(), journal.entries(stranger.tid(),
                search(JournalSearch.START, 100, EventType.ACCESS_DENIED, null, null)).rows());
    }

    @Tag("BF10")
    @Test
    @DisplayName("Alertes : règle avec précision, acteur de l'événement déclencheur de la même requête")
    void alerts() {
        UUID tenant = officer.tid();
        write(tenant, EventType.SERVICE_NOT_CONFIGURED, "u-clin", "-", "r1");
        write(tenant, EventType.ALERT_RAISED, "system", "SERVICE_NOT_CONFIGURED:active_kek", "r1");
        write(tenant, EventType.ALERT_RAISED, "system", "A1", "r2");
        write(tenant, EventType.ALERT_RAISED, "system", "A1B", Correlation.NONE);
        List<JournalService.RaisedAlert> found = journal.alerts(tenant, search(JournalSearch.START, 100,
                EventType.ALERT_RAISED, AlertRule.SERVICE_NOT_CONFIGURED, null)).rows();
        assertEquals(1, found.size());
        assertEquals(Optional.of("u-clin"), found.getFirst().actor());
        List<JournalService.RaisedAlert> a1 = journal.alerts(tenant, search(JournalSearch.START, 100,
                EventType.ALERT_RAISED, AlertRule.A1, null)).rows();
        assertEquals(1, a1.size(), "A1B n'est pas A1");
        assertEquals(Optional.empty(), a1.getFirst().actor());
        assertEquals(Optional.empty(), journal.alerts(tenant, search(JournalSearch.START, 100, EventType.ALERT_RAISED,
                AlertRule.A1B, null)).rows().getFirst().actor(), "hors requête : aucun acteur supposé");
    }

    // ------------------------------------------------------------------------------------------- vérification, ancrage

    @Tag("SEC09")
    @Test
    @DisplayName("Contrôle quotidien : chaîne vérifiée puis ancrée sur deux volumes, une seule fois par jour")
    void dailyAnchor() throws Exception {
        UUID tenant = officer.tid();
        daily(Duration.ZERO);
        assertArrayEquals(Files.readAllBytes(anchor("anchors", tenant)), Files.readAllBytes(anchor("anchors-copy", tenant)));
        assertEquals(1, entries(tenant, EventType.CHAIN_VERIFIED).size());
        assertEquals(1, entries(tenant, EventType.CHAIN_ANCHORED).size());
        int size = chain(tenant).size();
        daily(Duration.ZERO);
        assertEquals(size, chain(tenant).size(), "rien de plus le même jour");

        daily(Duration.ofDays(1));
        VerificationReport report = at(Duration.ofDays(1)).verify(tenant, "u-1");
        assertTrue(report.ok(), report.problems().toString());
        assertEquals(2, report.anchorsChecked());
        assertEquals(List.of("KEY_NOT_EXPORTED SUCCESS", "KEY_NOT_EXPORTED SUCCESS"), entries(tenant, EventType.ALERT_RAISED).stream()
                .filter(a -> !a.startsWith("A5")).toList(), "clé jamais exportée : une alerte par jour, et rien d'autre");
    }

    @Test
    @DisplayName("Copie de l'ancrage du jour manquante (arrêt entre deux écritures) : complétée au passage suivant")
    void interruptedAnchor() throws Exception {
        UUID tenant = officer.tid();
        daily(Duration.ZERO);
        Files.delete(anchor("anchors-copy", tenant));
        daily(Duration.ZERO);
        assertTrue(Files.exists(anchor("anchors-copy", tenant)));
        assertTrue(journal.verify(tenant, "u-1").ok());
    }

    @Tag("SEC07")
    @Tag("SEC09")
    @Test
    @DisplayName("Entrée modifiée en base : anomalie, alerte A7, et la chaîne falsifiée n'est jamais ancrée")
    void tamperedChain() throws Exception {
        UUID tenant = officer.tid();
        platform.sql(FORCED + "UPDATE audit_log SET actor = 'u-faux' WHERE tenant_id = ? AND seq = 1", tenant);
        daily(Duration.ZERO);
        assertFalse(Files.exists(anchor("anchors", tenant)));
        assertEquals(List.of(), entries(tenant, EventType.CHAIN_ANCHORED));
        assertTrue(entries(tenant, EventType.CHAIN_VERIFIED).getFirst().endsWith("FAILURE"));
        assertTrue(entries(tenant, EventType.ALERT_RAISED).contains("A7 SUCCESS"));
        assertEquals(List.of(ProblemKind.HASH_MISMATCH), kinds(journal.verify(tenant, "u-1")));
        assertEquals(1, entries(tenant, EventType.ALERT_RAISED).stream().filter(a -> a.startsWith("A7")).count(),
                "une alerte par jour");
        assertTrue(journal.verify(stranger.tid(), "u-2").ok(), "les autres chaînes ne sont pas touchées");
    }

    @Tag("SEC09")
    @Test
    @DisplayName("Fin du journal effacée en base, ou ancrages effacés des deux volumes : révélés")
    void truncatedChainOrErasedAnchors() throws Exception {
        daily(Duration.ZERO);
        UUID tenant = officer.tid();
        platform.sql(FORCED + "DELETE FROM audit_log WHERE tenant_id = ? AND seq > 1", tenant);
        assertFalse(journal.verify(tenant, "u-1").ok());

        UUID other = stranger.tid();
        Files.delete(anchor("anchors", other));
        assertFalse(journal.verify(other, "u-2").ok());
        Files.delete(anchor("anchors-copy", other));
        assertEquals(List.of(ProblemKind.ANCHOR_MISSING), kinds(journal.verify(other, "u-2")));
    }

    @Test
    @DisplayName("Volume d'ancrage inutilisable : alerte ANCHOR_FAILURE, une fois par jour ; rien n'est dit intègre")
    void anchorVolumeFailure() throws Exception {
        UUID tenant = officer.tid();
        Files.writeString(dir.resolve("data").resolve("anchors"), "x"); // un fichier à la place du dossier
        daily(Duration.ZERO);
        daily(Duration.ZERO);
        assertEquals(List.of(), entries(tenant, EventType.CHAIN_VERIFIED));
        assertEquals(1, entries(tenant, EventType.ALERT_RAISED).stream().filter("ANCHOR_FAILURE SUCCESS"::equals).count());
        daily(Duration.ofHours(27));
        assertTrue(entries(tenant, EventType.ALERT_RAISED).contains("VERIFICATION_STALE SUCCESS"));
    }

    @Test
    @DisplayName("Établissement sans clé, et plateforme : chaîne vérifiée et ancrée chaque jour avec la clé de la plateforme")
    void platformAnchors() throws Exception {
        platform.platformKey();
        UUID bare = platform.bareSite();
        List<UUID> tenants = List.of(bare, TenantIds.PLATFORM);
        tenants.forEach(t -> write(t, EventType.AUTH_FAILURE, "u-1", "-", "corr-1"));
        daily(Duration.ZERO);
        for (UUID tenant : tenants) {
            assertTrue(entries(tenant, EventType.CHAIN_VERIFIED).getLast().endsWith(".0 SUCCESS"));
            assertEquals(1, entries(tenant, EventType.CHAIN_ANCHORED).size());
            assertArrayEquals(Files.readAllBytes(anchor("anchors", tenant)), Files.readAllBytes(anchor("anchors-copy", tenant)));
            VerificationReport report = journal.verify(tenant, "u-1");
            assertTrue(report.ok(), report.problems().toString());
            assertEquals(1, report.anchorsChecked());
        }
        // L'établissement reçoit sa clé, et la clé de la plateforme change : les anciens ancrages restent valides.
        platform.admin(bare, "issuer", "--label", "Site");
        platform.admin(bare, "key-new");
        platform.replacePlatformKey();
        daily(Duration.ofDays(1));
        for (UUID tenant : tenants) {
            VerificationReport report = at(Duration.ofDays(1)).verify(tenant, "u-1");
            assertTrue(report.ok(), report.problems().toString());
            assertEquals(2, report.anchorsChecked());
        }
    }

    @Test
    @DisplayName("Chaîne de la plateforme entièrement réécrite, avec un chaînage exact : révélée par son ancrage")
    void rewrittenPlatformChain() throws Exception {
        platform.platformKey();
        write(TenantIds.PLATFORM, EventType.AUTH_FAILURE, "u-1", "-", "corr-1");
        daily(Duration.ZERO);
        assertTrue(journal.verify(TenantIds.PLATFORM, "u-1").ok());

        List<AuditEntry> original = chain(TenantIds.PLATFORM);
        byte[] previous = store(TenantIds.PLATFORM).genesis();
        for (AuditEntry e : original) {
            AuditEvent event = e.event().actor().equals("u-1") && e.event().type() == EventType.AUTH_FAILURE
                    ? new AuditEvent(e.event().timestamp(), EventType.AUTH_SUCCESS, "u-faux", "-", Result.SUCCESS, "corr-1")
                    : e.event();
            AuditEntry forged = AuditChain.build(e.seq(), event, previous);
            platform.sql(FORCED + "UPDATE audit_log SET type = ?, actor = ?, result = ?, prev_hash = ?, entry_hash = ? "
                            + "WHERE tenant_id = ? AND seq = ?", event.type().name(), event.actor(), event.result().name(),
                    forged.prevHash(), forged.entryHash(), TenantIds.PLATFORM, forged.seq());
            previous = forged.entryHash();
        }
        assertTrue(chain(TenantIds.PLATFORM).stream().anyMatch(e -> e.event().actor().equals("u-faux")));
        assertEquals(List.of(ProblemKind.ANCHOR_HEAD_MISMATCH), kinds(journal.verify(TenantIds.PLATFORM, "u-1")),
                "la chaîne seule paraît intègre");
        assertTrue(entries(TenantIds.PLATFORM, EventType.ALERT_RAISED).contains("A7 SUCCESS"));
        daily(Duration.ofDays(1));
        assertEquals(1, entries(TenantIds.PLATFORM, EventType.CHAIN_ANCHORED).size(), "la chaîne falsifiée n'est pas ancrée");
    }

    @Test
    @DisplayName("Ancrage d'une chaîne recopié pour une autre, sous la même clé de plateforme : signature refusée")
    void anchorOfAnotherChain() throws Exception {
        platform.platformKey();
        UUID one = platform.bareSite();
        UUID two = platform.bareSite();
        List.of(one, two).forEach(t -> write(t, EventType.AUTH_FAILURE, "u-1", "-", "corr-1"));
        daily(Duration.ZERO);
        for (String volume : List.of("anchors", "anchors-copy")) {
            Files.write(anchor(volume, two), Files.readAllBytes(anchor(volume, one)));
        }
        assertEquals(List.of(ProblemKind.ANCHOR_SIGNATURE_INVALID), kinds(journal.verify(two, "u-1")));
    }

    @Test
    @DisplayName("Clé de la plateforme absente du magasin : aucun ancrage, alerte chaque jour ; clé d'établissement : pas de secours")
    void missingPlatformKey() throws Exception {
        platform.platformKey();
        UUID bare = platform.bareSite();
        write(bare, EventType.AUTH_FAILURE, "u-1", "-", "corr-1");
        platform.emptyStore();
        daily(Duration.ZERO);
        daily(Duration.ZERO);
        for (UUID tenant : List.of(bare, TenantIds.PLATFORM, officer.tid())) {
            assertEquals(List.of(), entries(tenant, EventType.CHAIN_ANCHORED));
            assertEquals(1, entries(tenant, EventType.ALERT_RAISED).stream().filter("ANCHOR_FAILURE SUCCESS"::equals).count());
        }
    }

    // ------------------------------------------------------------------------------------------- exports des clés

    @Test
    @DisplayName("Clé active sans export : alerte une fois par jour, établissement et plateforme, jusqu'à l'export")
    void exportAlert() throws Exception {
        platform.platformKey();
        String alert = "KEY_NOT_EXPORTED SUCCESS";
        List<UUID> tenants = List.of(officer.tid(), TenantIds.PLATFORM);
        daily(Duration.ZERO);
        daily(Duration.ZERO);
        tenants.forEach(t -> assertEquals(1, entries(t, EventType.ALERT_RAISED).stream().filter(alert::equals).count()));
        daily(Duration.ofDays(1));
        tenants.forEach(t -> assertEquals(2, entries(t, EventType.ALERT_RAISED).stream().filter(alert::equals).count()));

        platform.export();
        daily(Duration.ofDays(2));
        tenants.forEach(t -> assertEquals(2, entries(t, EventType.ALERT_RAISED).stream().filter(alert::equals).count()));

        KeyRegistryService keys = new KeyRegistryService(platform.api, platform.keks);
        keys.create(officer, Optional.of(keys.list(officer).keys().getFirst().kid));
        daily(Duration.ofDays(3));
        assertEquals(3, entries(officer.tid(), EventType.ALERT_RAISED).stream().filter(alert::equals).count(),
                "la nouvelle clé n'est pas dans l'ancien export");
        assertEquals(2, entries(TenantIds.PLATFORM, EventType.ALERT_RAISED).stream().filter(alert::equals).count());
    }

    @Tag("SEC-R04")
    @Test
    @DisplayName("SEC-R04 : aucun essai de restauration depuis plus de 30 jours : alerte ; essai déclaré : plus d'alerte")
    void restoreTestAge() throws Exception {
        platform.platformKey();
        java.util.function.LongSupplier raised = () -> entries(TenantIds.PLATFORM, EventType.ALERT_RAISED).stream()
                .filter("RESTORE_TEST_STALE SUCCESS"::equals).count();
        daily(Duration.ofDays(29));
        assertEquals(0, raised.getAsLong());
        daily(Duration.ofDays(31));
        daily(Duration.ofDays(31));
        assertEquals(1, raised.getAsLong(), "une par jour");
        at(Duration.ofDays(31)).write(TenantIds.PLATFORM, EventType.RESTORE_TESTED, "cli:test", "restore", Result.SUCCESS);
        daily(Duration.ofDays(60));
        assertEquals(1, raised.getAsLong());
        daily(Duration.ofDays(62));
        assertEquals(2, raised.getAsLong());
    }

    // ------------------------------------------------------------------------------------------- fichiers orphelins

    @Test
    @DisplayName("Fichiers orphelins : comptés et nommés une fois, alerte chaque jour, jamais supprimés ; fichier récent ignoré")
    void orphans() throws Exception {
        platform.platformKey();
        ProcessingQueue queue = new ProcessingQueue(Runnable::run);
        ImageCalls http = new ImageCalls(new ImageService(platform.api, platform.keks, platform.files(), queue,
                platform.chain(), Clock.systemUTC()), queue, platform.chain());
        MedImagePrincipal clinician = TestPlatform.principal(officer.tid(), Roles.CLINICIEN);
        assertEquals(201, http.as(clinician).post(DicomPipelineSupport.fichier(PipelineSupport.normalImage())).getStatus());
        CryptoService crypto = new CryptoService(new TenantKeyProvider(platform.api, officer.tid(), platform.keks));
        UUID orphan = platform.files().store(crypto, crypto.activeKid(), new byte[] {1, 2, 3});
        Path temporary = platform.storedFiles().stream().filter(f -> f.endsWith(orphan.toString())).findFirst().orElseThrow()
                .resolveSibling(UUID.randomUUID().toString().replaceFirst("^..", orphan.toString().substring(0, 2)) + ".part");
        Files.write(temporary, new byte[1]);

        daily(Duration.ofHours(23));
        assertEquals(List.of(), entries(TenantIds.PLATFORM, EventType.ORPHANS_CHECKED), "fichiers récents : import en cours possible");
        assertEquals(List.of(), entries(TenantIds.PLATFORM, EventType.ORPHAN_FILE));

        List<Path> before = platform.storedFiles().stream().filter(f -> f.toString().contains("files")).toList();
        daily(Duration.ofHours(49));
        daily(Duration.ofHours(49));
        assertEquals(List.of("orphans:2.1 FAILURE"), entries(TenantIds.PLATFORM, EventType.ORPHANS_CHECKED));
        assertEquals(List.of(orphan + " FAILURE"), entries(TenantIds.PLATFORM, EventType.ORPHAN_FILE));
        daily(Duration.ofHours(73));
        assertEquals(2, entries(TenantIds.PLATFORM, EventType.ORPHANS_CHECKED).size());
        assertEquals(1, entries(TenantIds.PLATFORM, EventType.ORPHAN_FILE).size(), "nommé une seule fois");
        assertEquals(2, entries(TenantIds.PLATFORM, EventType.ALERT_RAISED).stream().filter("ORPHAN_FILES SUCCESS"::equals).count());
        assertEquals(before, platform.storedFiles().stream().filter(f -> f.toString().contains("files")).toList(), "rien n'est supprimé");
        assertEquals(List.of(), entries(officer.tid(), EventType.ORPHAN_FILE));
    }

    @Test
    @DisplayName("Chaîne historique, antérieure au multi-tenant, dont la genèse est à zéro, vérifiée et prolongée")
    void legacyChain() throws Exception {
        UUID tenant = UUID.fromString(platform.value("SELECT id::text FROM tenant WHERE legacy_default"));
        platform.sql("UPDATE tenant SET legacy_chain = true WHERE id = ?", tenant);
        try {
            AuditEntry first = AuditChain.build(1, new AuditEvent(Instant.ofEpochMilli(1_700_000_000_000L),
                    EventType.AUTH_SUCCESS, "u-1", "-", Result.SUCCESS, "corr-1"), new byte[32]);
            platform.sql(FORCED + "INSERT INTO audit_log (tenant_id, seq, ts_ms, type, actor, resource, result, corr, "
                            + "prev_hash, entry_hash) VALUES (?, 1, ?, 'AUTH_SUCCESS', 'u-1', '-', 'SUCCESS', 'corr-1', ?, ?)",
                    tenant, first.event().timestamp().toEpochMilli(), first.prevHash(), first.entryHash());
            VerificationReport report = journal.verify(tenant, "u-1");
            assertTrue(report.ok(), report.problems().toString());
            assertEquals(1, report.entriesChecked());
            assertEquals(2, journal.verify(tenant, "u-1").entriesChecked(), "prolongée par le premier résultat");
            platform.sql(FORCED + "UPDATE audit_log SET actor = 'u-2' WHERE tenant_id = ? AND seq = 1", tenant);
            assertFalse(journal.verify(tenant, "u-1").ok());
        } finally {
            platform.sql(FORCED + "DELETE FROM audit_log WHERE tenant_id = ?", tenant);
            platform.sql("UPDATE tenant SET legacy_chain = false WHERE id = ?", tenant);
        }
    }

    // ------------------------------------------------------------------------------------------- originaux

    @Tag("SEC05")
    @Tag("SEC07")
    @Test
    @DisplayName("Originaux relus chaque jour ; fichier altéré ou perdu : inscrit au journal, alerte A6")
    void originals() throws Exception {
        ProcessingQueue queue = new ProcessingQueue(Runnable::run);
        ImageCalls http = new ImageCalls(new ImageService(platform.api, platform.keks, platform.files(), queue,
                platform.chain(), Clock.systemUTC()), queue, platform.chain());
        MedImagePrincipal clinician = TestPlatform.principal(officer.tid(), Roles.CLINICIEN);
        byte[] file = DicomPipelineSupport.fichier(PipelineSupport.normalImage());
        assertEquals(201, http.as(clinician).post(file).getStatus());
        Path stored = platform.storedFiles().getFirst();

        daily(Duration.ZERO);
        daily(Duration.ZERO);
        assertEquals(List.of("originals:1.0 SUCCESS"), entries(officer.tid(), EventType.ORIGINALS_CHECKED));
        assertEquals(List.of(), entries(stranger.tid(), EventType.ORIGINALS_CHECKED), "aucun original");

        byte[] sealed = Files.readAllBytes(stored);
        sealed[sealed.length / 2] ^= 1;
        Files.write(stored, sealed);
        daily(Duration.ofDays(1));
        assertEquals(List.of("originals:1.0 SUCCESS", "originals:1.1 FAILURE"),
                entries(officer.tid(), EventType.ORIGINALS_CHECKED));
        assertEquals(1, entries(officer.tid(), EventType.ORIGINAL_HASH_MISMATCH).size());
        assertTrue(entries(officer.tid(), EventType.ALERT_RAISED).stream().anyMatch(a -> a.startsWith("A6")));

        Files.delete(stored);
        daily(Duration.ofDays(2));
        assertEquals("originals:1.1 FAILURE", entries(officer.tid(), EventType.ORIGINALS_CHECKED).getLast());
    }

    // ------------------------------------------------------------------------------------------- réglages

    @Tag("BF09")
    @Test
    @DisplayName("Réglage changé : relu en base, inscrit avec l'alerte A5 ; même valeur : rien ; autre établissement intact")
    void policy() {
        PolicyService policy = new PolicyService(platform.api);
        MedImagePrincipal admin = TestPlatform.principal(officer.tid(), Roles.ADMINISTRATEUR);
        for (TenantParameter p : TenantParameter.values()) {
            // Seule l'émission dégradée est permise dès la déclaration de l'établissement (RM05).
            assertEquals(p == TenantParameter.DEGRADED_EMISSION, policy.values(admin).get(p), p.code());
            assertFalse(policy.set(admin, p, false));
            int before = chain(admin.tid()).size();
            assertTrue(policy.set(admin, p, true));
            assertTrue(policy.set(admin, p, true));
            List<AuditEntry> all = chain(admin.tid());
            assertEquals(List.of(admin.sub() + " policy_" + p.column() + "_on", "system A5"),
                    all.subList(before, all.size()).stream().map(e -> e.event().actor() + " " + e.event().resource())
                            .toList());
        }
        assertFalse(policy.set(admin, TenantParameter.BURNED_IN, false));
        assertTrue(policy.values(admin).get(TenantParameter.DEGRADED_EMISSION), "les autres réglages ne changent pas");
        policy.values(stranger).forEach((p, on) -> assertEquals(p == TenantParameter.DEGRADED_EMISSION, on, p.code()));
    }

    // ------------------------------------------------------------------------------------------- clés

    @Tag("SEC-D05")
    @Test
    @DisplayName("Rotation : nouveau kid actif, clés publiques justes, ancien kid gardé ; ancien ancrage toujours valide")
    void rotation() {
        KeyRegistryService keys = new KeyRegistryService(platform.api, platform.keks);
        daily(Duration.ZERO);
        int old = keys.list(officer).keys().getFirst().kid;
        assertThrows(KeyConflictException.class, () -> keys.create(officer, Optional.empty()), "un kid est déjà actif");
        int kid = keys.create(officer, Optional.of(old));
        assertThrows(KeyConflictException.class, () -> keys.create(officer, Optional.of(old)), "déjà remplacé");

        Map<Integer, List<SigningKeyRow>> byKid = keys.list(officer).keys().stream()
                .collect(Collectors.groupingBy(k -> k.kid));
        assertEquals(Set.of(old, kid), byKid.keySet());
        assertTrue(byKid.get(old).stream().allMatch(k -> k.validTo != null && k.revokedAt == null));
        assertTrue(byKid.get(kid).stream().allMatch(k -> k.validTo == null));
        assertArrayEquals(Ed25519.rawPublicKey(NewKek.crypto(kid, platform.keks.kek(kid).orElseThrow()).publicKey(kid)),
                byKid.get(kid).stream().filter(k -> k.usage.equals("signature_w")).findFirst().orElseThrow().publicKey);
        assertTrue(chain(officer.tid()).stream().map(AuditEntry::event)
                .anyMatch(e -> e.actor().equals(officer.sub()) && e.resource().equals("kek_active:" + kid)));
        assertTrue(journal.verify(officer.tid(), "u-1").ok(), "ancrage signé par l'ancienne clé");
        daily(Duration.ofDays(1));
        assertEquals(2, at(Duration.ofDays(1)).verify(officer.tid(), "u-1").anchorsChecked());
    }

    @Tag("SEC-K05")
    @Test
    @DisplayName("SEC-K05 révocation : changements notifiés par l'alerte A5 ; import refusé jusqu'à une nouvelle clé ; kid d'un autre établissement inconnu ; limite par jour")
    void revocation() throws Exception {
        KeyRegistryService keys = new KeyRegistryService(platform.api, platform.keks);
        ImageService images = new ImageService(platform.api, platform.keks, platform.files(),
                new ProcessingQueue(Runnable::run), platform.chain(), Clock.systemUTC());
        int kid = keys.list(officer).keys().getFirst().kid;
        assertFalse(keys.known(stranger, kid));
        assertFalse(keys.revoke(stranger, kid, RevocationReason.OTHER), "kid d'un autre établissement");
        images.requireConfigured(officer);

        Correlation.set(Correlation.newId()); // comme CorrelationIdFilter à chaque requête
        assertTrue(keys.revoke(officer, kid, RevocationReason.COMPROMISE));
        assertThrows(KeyConflictException.class, () -> keys.revoke(officer, kid, RevocationReason.OTHER));
        assertTrue(keys.list(officer).keys().stream()
                .allMatch(k -> k.revokedAt != null && k.revocationReason.equals("compromission")));
        assertThrows(ServiceNotConfiguredException.class, () -> images.requireConfigured(officer));

        int active = keys.create(officer, Optional.empty());
        images.requireConfigured(officer);
        List<JournalService.RaisedAlert> raised = journal.alerts(officer.tid(), search(JournalSearch.START, 2,
                EventType.ALERT_RAISED, AlertRule.A5, null)).rows();
        assertEquals(List.of("A5:kek_active." + active, "A5:key_revoked." + kid), raised.stream().map(a -> a.row().resource).toList());
        assertTrue(raised.stream().allMatch(a -> a.actor().equals(Optional.of(officer.sub()))), "compte qui a fait le changement");
        for (int i = 0; i < 4; i++) {
            active = keys.create(officer, Optional.of(active));
        }
        int last = active;
        assertThrows(KeyLimitException.class, () -> keys.create(officer, Optional.of(last)));
        images.requireConfigured(stranger);

        MedImagePrincipal undeclared = TestPlatform.principal(platform.bareSite(), Roles.RESPONSABLE_SECURITE);
        assertThrows(ServiceNotConfiguredException.class, () -> keys.create(undeclared, Optional.empty()));
        assertEquals(List.of(), keys.list(undeclared).keys());
    }
}
