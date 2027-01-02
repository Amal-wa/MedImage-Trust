package tn.medimagetrust.api.data;

import jakarta.data.Limit;
import jakarta.persistence.EntityManagerFactory;
import org.hibernate.StatelessSession;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.api.rest.AuditChainSink;
import tn.medimagetrust.audit.AuditChain;
import tn.medimagetrust.audit.AuditConflictException;
import tn.medimagetrust.audit.AuditEntry;
import tn.medimagetrust.audit.AuditEvent;
import tn.medimagetrust.audit.AuditException;
import tn.medimagetrust.audit.AuditLog;
import tn.medimagetrust.audit.EventType;
import tn.medimagetrust.audit.Result;
import tn.medimagetrust.common.audit.AuditChainFormat;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.common.data.LocalPersistence;
import tn.medimagetrust.crypto.Ed25519;
import tn.medimagetrust.db.testsupport.PostgresSupport;
import tn.medimagetrust.watermark.PublicKeyStatusRegistry.KeyMetadata;
import tn.medimagetrust.watermark.PublicKeyStatusRegistry.KeyStatus;

import java.security.KeyPair;
import java.security.SecureRandom;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import java.util.function.ToIntFunction;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Dépôts d'api sur PostgreSQL 18, avec les comptes de production ({@code medimage_api}, {@code medimage_admin}) et le
 * schéma des migrations. Deux établissements : A émet, B reçoit.
 */
@Tag("postgres")
@DisplayName("Dépôts d'api sur PostgreSQL : schéma, cloisonnement, journal, registre des clés, dépôt entre tenants")
class ApiPostgresTest {

    private static final SecureRandom RANDOM = new SecureRandom();
    private static final Clock CLOCK = Clock.systemUTC();

    private static PostgresSupport db;
    private static String unavailable;
    private static EntityManagerFactory apiUnit;
    private static EntityManagerFactory adminUnit;
    private static DataSessions api;
    private static DataSessions admin;

    /** Un établissement de test, prêt à émettre et à recevoir. */
    private record Site(UUID tenant, UUID clinician, UUID specialist, int kid, KeyPair signing) {
    }

    private static Site a;
    private static Site b;

    @BeforeAll
    static void open() throws Exception {
        try {
            db = PostgresSupport.open();
        } catch (org.opentest4j.TestAbortedException e) {
            unavailable = e.getMessage();
            return;
        }
        apiUnit = ApiPersistence.open(db.jdbcUrl(), db.user("api"), db.password(),
                Map.of("hibernate.connection.pool_size", "8"));
        adminUnit = ApiPersistence.open(db.jdbcUrl(), db.user("admin"), db.password(), Map.of());
        api = new DataSessions(() -> apiUnit);
        admin = new DataSessions(() -> adminUnit);
        a = site("Site A");
        b = site("Site B");
    }

    @BeforeEach
    void requireDatabase() {
        Assumptions.assumeTrue(unavailable == null, unavailable);
    }

    @AfterAll
    static void close() throws Exception {
        if (db != null) {
            apiUnit.close();
            adminUnit.close();
            db.close();
        }
    }

    // ------------------------------------------------------------------------------------------- schéma

    @Test
    @DisplayName("Toutes les entités correspondent au schéma des migrations (validate, compte d'api)")
    void entitiesMatchSchema() {
        List<Class<?>> readable = new ArrayList<>(ApiPersistence.ENTITIES);
        readable.remove(TenantExchangeRow.class); // lue par l'outil d'administration seulement
        validate(readable, "api");
        validate(List.of(TenantExchangeRow.class), "admin");
    }

    private static void validate(List<Class<?>> entities, String account) {
        LocalPersistence.open("validation", entities, db.jdbcUrl(), db.user(account), db.password(),
                Map.of("hibernate.hbm2ddl.auto", "validate",
                        "jakarta.persistence.schema-generation.database.action", "validate",
                        "hibernate.boot.allow_jdbc_metadata_access", "true")).close();
    }

    // ------------------------------------------------------------------------------------------- cloisonnement

    @Test
    @DisplayName("Image, décision, traitement, destinataire, protocole : introuvables depuis un autre tenant")
    void otherTenantSeesNothing() {
        UUID recipient = recipient(a, a.tenant(), a.specialist(), "clinique");
        ImageRow image = image(a);
        ProcessingJobRow job = new ProcessingJobRow();
        job.id = UUID.randomUUID();
        job.kind = "analyse_image";
        job.subject = a.clinician();
        job.deadlineAt = Instant.now().plusSeconds(600);
        api.inTransaction(a.tenant(), s -> {
            new JobRepository_(s).insert(job);
            return null;
        });

        assertTrue(images(a, r -> r.image(image.id)).isPresent());
        assertTrue(images(b, r -> r.image(image.id)).isEmpty());
        assertFalse(images(a, r -> r.page(Page.Position.START, 100).rows()).isEmpty());
        assertTrue(images(b, r -> r.page(Page.Position.START, 100).rows()).stream().noneMatch(i -> i.id.equals(image.id)));
        assertEquals(0, changed(b, r -> r.notMarkable(image.id, "overlay_present")), "écriture sans effet");
        assertEquals("analyse_en_cours", images(a, r -> r.image(image.id)).orElseThrow().state);

        assertTrue(api.inTransaction(a.tenant(), s -> new JobRepository_(s).job(job.id, a.clinician())).isPresent());
        assertTrue(api.inTransaction(a.tenant(), s -> new JobRepository_(s).job(job.id, a.specialist())).isEmpty(),
                "seul le demandeur lit son traitement");
        assertTrue(api.inTransaction(b.tenant(), s -> new JobRepository_(s).job(job.id, a.clinician())).isEmpty());

        assertTrue(directory(a, r -> r.recipient(recipient)).isPresent());
        assertTrue(directory(b, r -> r.recipient(recipient)).isEmpty());
        assertTrue(api.inTransaction(b.tenant(), s -> new KeyRepository_(s).kek(a.kid())).isEmpty());
    }

    @Test
    @DisplayName("Ligne insérée avec l'identifiant d'un autre tenant : refusée")
    void tenantCannotBeForged() {
        ImageRow image = newImage(a);
        image.kekKid = b.kid();
        assertThrows(RuntimeException.class, () -> images(a, r -> {
            r.insert(image);
            return null;
        }), "KEK d'un autre établissement");
        image.kekKid = a.kid();
        image.tenantId = b.tenant();
        assertThrows(RuntimeException.class, () -> images(a, r -> {
            r.insert(image);
            return null;
        }), "tenant forgé");
    }

    @Test
    @DisplayName("Le compte d'api ne modifie ni l'annuaire, ni les habilitations, ni les relations, ni les clés")
    void referenceDataIsReadOnlyForApi() {
        assertRefused(s -> new DirectoryRepository_(s).setRecipientActive(UUID.randomUUID(), false));
        assertRefused(s -> {
            new DirectoryRepository_(s).saveCapability(a.tenant(), a.clinician(), "extraction_lien", true);
            return null;
        });
        assertRefused(s -> {
            new DirectoryRepository_(s).saveExchange(a.tenant(), b.tenant(), "clinique", true);
            return null;
        });
        assertRefused(s -> {
            new DirectoryRepository_(s).savePolicy(a.tenant(), true);
            return null;
        });
        assertRefused(s -> new KeyRepository_(s).retireKek(a.kid(), Instant.now()));
        assertRefused(s -> new KeyRepository_(s).nextKid());
    }

    @Test
    @DisplayName("Émission dégradée permise par défaut (RM05), habilitation fausse ; écrites par l'outil, relues par api")
    void policyAndCapability() {
        Site site = site("Site politique");
        assertTrue(directory(site, r -> r.policy(site.tenant())).orElseThrow().degradedEmissionAllowed);
        assertEquals(0, capabilities(site, site.clinician(), "export_recherche"));
        for (boolean value : new boolean[] {false, true, false}) {
            admin.inTransaction(site.tenant(), s -> {
                DirectoryRepository r = new DirectoryRepository_(s);
                r.savePolicy(site.tenant(), value);
                r.saveCapability(site.tenant(), site.clinician(), "export_recherche", value);
                return null;
            });
            assertEquals(value, directory(site, r -> r.policy(site.tenant())).orElseThrow().degradedEmissionAllowed);
            assertEquals(value ? 1 : 0,
                    capabilities(site, site.clinician(), "export_recherche"));
        }
        assertEquals(0, capabilities(site, site.clinician(), "extraction_lien"));
        assertEquals(0, capabilities(site, site.specialist(), "export_recherche"));
    }

    // ------------------------------------------------------------------------------------------- RONI

    @Test
    @DisplayName("Marquable seulement après une décision « valider » du même masque")
    void maskMustBeApproved() {
        ImageRow image = image(a);
        byte[] mask = random(32);
        assertEquals(1, changed(a, r -> r.proposeMask(image.id, mask, 400, (short) 4)));
        assertEquals(0, changed(a, r -> r.proposeMask(image.id, mask, 400, (short) 4)), "une seule proposition");
        assertThrows(RuntimeException.class, () -> images(a, r -> r.markable(image.id)), "sans décision");
        decide(a, image.id, mask);
        assertThrows(RuntimeException.class, () -> decide(a, image.id, mask), "une seule décision");
        assertEquals(1, changed(a, r -> r.markable(image.id)));
        assertEquals("marquable", images(a, r -> r.image(image.id)).orElseThrow().state);
        assertTrue(images(a, r -> r.decision(image.id)).orElseThrow().noBurnedText);
    }

    // ------------------------------------------------------------------------------------------- journal

    @Test
    @DisplayName("Journal : genèse du tenant, chaîne vérifiable, relue à l'identique après un redémarrage")
    void auditIsPersistent() {
        Site site = site("Site journal");
        PostgresAuditStore store = new PostgresAuditStore(api, site.tenant());
        assertTrue(store.head().isEmpty());
        assertTrue(store.first().isEmpty());
        assertArrayEquals(AuditChainFormat.genesis(site.tenant()), store.genesis());
        AuditLog log = new AuditLog(store, null, null);
        AuditEntry first = log.append(event("u-1"));
        AuditEntry second = log.append(event("u-2"));
        assertArrayEquals(store.genesis(), first.prevHash());
        assertArrayEquals(first.entryHash(), second.prevHash());

        PostgresAuditStore reopened = new PostgresAuditStore(api, site.tenant());
        assertEquals(2, reopened.head().orElseThrow().seq());
        assertEquals("u-1", reopened.first().orElseThrow().event().actor());
        assertArrayEquals(second.entryHash(), reopened.get(2).orElseThrow().entryHash());
        assertEquals(second.event(), reopened.get(2).orElseThrow().event());
        assertEquals(List.of(1L, 2L), reopened.range(1, 10).stream().map(AuditEntry::seq).toList());
        assertTrue(reopened.range(2, 1).isEmpty());
        assertChain(site);
        assertTrue(new PostgresAuditStore(api, b.tenant()).range(1, 1000).stream()
                .noneMatch(e -> e.event().actor().equals("u-1")), "chaîne invisible d'un autre tenant");
    }

    @Test
    @DisplayName("Entrée mal chaînée ou séquence déjà prise : refusée, sans détail")
    void badEntryIsRefused() {
        Site site = site("Site chaîne");
        PostgresAuditStore store = new PostgresAuditStore(api, site.tenant());
        store.appendNext(event("u-1"));
        AuditEntry taken = AuditChain.build(1, event("u-2"), store.genesis());
        assertThrows(AuditConflictException.class, () -> store.append(taken));
        AuditEntry badPrevious = AuditChain.build(2, event("u-2"), random(32));
        AuditException e = assertThrows(AuditException.class, () -> store.append(badPrevious));
        assertFalse(e.getMessage().contains("u-2"));
        assertEquals(1, store.head().orElseThrow().seq());
    }

    @Test
    @DisplayName("Huit écrivains en même temps sur la même chaîne : aucune perte, aucun trou, chaîne intacte")
    void concurrentWriters() throws Exception {
        Site site = site("Site concurrent");
        int writers = 8;
        int each = 10;
        CyclicBarrier start = new CyclicBarrier(writers);
        List<Callable<Void>> work = new ArrayList<>();
        for (int w = 0; w < writers; w++) {
            String actor = "u-" + w;
            work.add(() -> {
                // une instance par écrivain, comme deux serveurs : aucun verrou Java commun
                PostgresAuditStore store = new PostgresAuditStore(api, site.tenant());
                start.await(20, TimeUnit.SECONDS);
                for (int i = 0; i < each; i++) {
                    store.appendNext(event(actor));
                }
                return null;
            });
        }
        runAll(work);
        assertEquals(writers * each, new PostgresAuditStore(api, site.tenant()).head().orElseThrow().seq());
        assertChain(site);
    }

    @Test
    @DisplayName("Événement commun écrit par AuditChainSink : même chaîne, type et ressource attendus")
    void sinkWritesToDatabase() {
        Site site = site("Site adaptateur");
        AuditChainSink sink = new AuditChainSink(t -> new AuditLog(new PostgresAuditStore(api, t), null, null));
        sink.record(tn.medimagetrust.common.audit.AuditEvent.of(site.tenant(), AuditEventType.ACCESS_DENIED, "u-1",
                "revoquerCle", AuditOutcome.FAILURE, "role_denied", CLOCK));
        AuditEvent e = new PostgresAuditStore(api, site.tenant()).head().orElseThrow().event();
        assertEquals(EventType.ACCESS_DENIED, e.type());
        assertEquals(Result.DENIED, e.result());
        assertEquals("ACCESS_DENIED:revoquerCle", e.resource());
    }

    // ------------------------------------------------------------------------------------------- registre des clés

    @Test
    @DisplayName("Registre : clé d'un autre établissement lisible par son kid ; retirée, puis révoquée ; kid inconnu vide")
    void keyRegistry() throws Exception {
        Site site = site("Site clés");
        PostgresKeyRegistry registry = new PostgresKeyRegistry(api, b.tenant(), CLOCK);
        KeyMetadata key = registry.findByKid(site.kid()).orElseThrow();
        assertEquals(KeyStatus.ACTIVE, key.status());
        assertEquals(site.signing().getPublic(), key.publicKey());
        assertTrue(key.isValidAt(Instant.now()));
        assertTrue(registry.findByKid(65_000).isEmpty());
        assertThrows(IllegalArgumentException.class, () -> registry.findByKid(-1));

        Instant end = Instant.now().minusSeconds(1);
        int ended = admin.inTransaction(site.tenant(), s -> new KeyRepository_(s).endValidity(site.kid(), end));
        assertEquals(1, ended);
        KeyMetadata retired = registry.findByKid(site.kid()).orElseThrow();
        assertEquals(KeyStatus.EXPIRED, retired.status());
        assertTrue(retired.isValidAt(end.minusSeconds(60)), "ancienne copie toujours vérifiable");
        assertFalse(retired.isValidAt(Instant.now()));

        try (Connection c = db.admin();
             PreparedStatement ps = c.prepareStatement(
                     "UPDATE signing_key SET revocation_reason = 'compromission' WHERE kid = ?")) {
            ps.setInt(1, site.kid());
            assertEquals(1, ps.executeUpdate());
        }
        KeyMetadata revoked = registry.findByKid(site.kid()).orElseThrow();
        assertEquals(KeyStatus.REVOKED, revoked.status());
        assertFalse(revoked.isValidAt(end.minusSeconds(60)), "révoquée : refus total");
    }

    @Test
    @DisplayName("Registre illisible : exception, jamais « clé inconnue »")
    void unreadableRegistryFailsClosed() {
        PostgresKeyRegistry registry = new PostgresKeyRegistry(new DataSessions(() -> null), a.tenant(), CLOCK);
        assertThrows(IllegalStateException.class, () -> registry.findByKid(a.kid()));
    }

    // ------------------------------------------------------------------------------------------- dépôt

    @Test
    @DisplayName("Dépôt : refusé sans relation d'échange ; avec, visible du seul destinataire, un événement par chaîne")
    void deposit() {
        Site from = site("Site émetteur");
        Site to = site("Site récepteur");
        UUID recipient = recipient(from, to.tenant(), to.specialist(), "clinique");
        EmissionRow refused = emission(from, recipient);
        assertThrows(RuntimeException.class, () -> issue(from, refused));
        assertTrue(emissions(from, r -> r.emission(refused.id, from.clinician())).isEmpty(), "tout est annulé");
        assertTrue(new PostgresAuditStore(api, to.tenant()).head().isEmpty());

        exchange(from, to);
        EmissionRow sent = emission(from, recipient);
        issue(from, sent);
        EmissionRow stored = emissions(from, r -> r.emission(sent.id, from.clinician())).orElseThrow();
        assertEquals("emise", stored.status);
        assertTrue(emissions(from, r -> r.emission(sent.id, from.specialist())).isEmpty(), "émetteur seulement");
        assertTrue(emissions(to, r -> r.emission(sent.id, from.clinician())).isEmpty());
        assertEquals(1, emissions(from, r -> r.markedCopies(sent.imageId)).size());

        ReceptionRow received = emissions(to, r -> r.reception(sent.id, to.specialist())).orElseThrow();
        assertArrayEquals(sent.copySha256, received.copySha256);
        assertEquals("Site émetteur", received.senderLabel);
        assertTrue(emissions(to, r -> r.reception(sent.id, to.clinician())).isEmpty(), "destinataire seulement");
        assertTrue(emissions(from, r -> r.reception(sent.id, to.specialist())).isEmpty());
        assertEquals(1, emissions(to, r -> r.received(to.specialist(), Page.Position.START, 10)).rows().size());

        for (Site site : List.of(from, to)) {
            assertEquals(EventType.COPY_ISSUED,
                    new PostgresAuditStore(api, site.tenant()).head().orElseThrow().event().type());
            assertChain(site);
        }
    }

    @Test
    @DisplayName("Dépôts croisés simultanés (A vers B et B vers A), avec d'autres écrivains : aucun interblocage")
    void crossedDeposits() throws Exception {
        Site x = site("Site X");
        Site y = site("Site Y");
        exchange(x, y);
        exchange(y, x);
        UUID toY = recipient(x, y.tenant(), y.specialist(), "clinique");
        UUID toX = recipient(y, x.tenant(), x.specialist(), "clinique");
        int rounds = 8;
        CyclicBarrier start = new CyclicBarrier(4);
        List<Callable<Void>> work = new ArrayList<>();
        work.add(() -> depositMany(start, x, toY, rounds));
        work.add(() -> depositMany(start, y, toX, rounds));
        for (Site site : List.of(x, y)) {
            work.add(() -> {
                start.await(20, TimeUnit.SECONDS);
                for (int i = 0; i < rounds; i++) {
                    new PostgresAuditStore(api, site.tenant()).appendNext(event("u-autre"));
                }
                return null;
            });
        }
        runAll(work);
        for (Site site : List.of(x, y)) {
            assertEquals(3 * rounds, new PostgresAuditStore(api, site.tenant()).head().orElseThrow().seq());
            assertChain(site);
        }
    }

    private static Void depositMany(CyclicBarrier start, Site from, UUID recipient, int rounds) throws Exception {
        List<EmissionRow> ready = new ArrayList<>();
        for (int i = 0; i < rounds; i++) {
            ready.add(emission(from, recipient));
        }
        start.await(60, TimeUnit.SECONDS);
        for (EmissionRow e : ready) {
            issue(from, e);
        }
        return null;
    }

    // ------------------------------------------------------------------------------------------- aides

    private static void runAll(List<Callable<Void>> work) throws Exception {
        try (ExecutorService pool = Executors.newFixedThreadPool(work.size())) {
            for (Future<Void> f : pool.invokeAll(work, 90, TimeUnit.SECONDS)) {
                f.get();
            }
        }
    }

    private static <T> T images(Site site, Function<ImageRepository, T> work) {
        return api.inTransaction(site.tenant(), s -> work.apply(new ImageRepository_(s)));
    }

    /** Nombre de lignes modifiées par une mise à jour d'image. */
    private static int changed(Site site, ToIntFunction<ImageRepository> work) {
        return images(site, work::applyAsInt);
    }

    /** 1 si le compte est habilité, 0 sinon. */
    private static long capabilities(Site site, UUID subject, String capability) {
        return directory(site, r -> r.capabilities(subject, capability));
    }

    private static <T> T directory(Site site, Function<DirectoryRepository, T> work) {
        return api.inTransaction(site.tenant(), s -> work.apply(new DirectoryRepository_(s)));
    }

    private static <T> T emissions(Site site, Function<EmissionRepository, T> work) {
        return api.inTransaction(site.tenant(), s -> work.apply(new EmissionRepository_(s)));
    }

    private static void assertRefused(Function<StatelessSession, Object> work) {
        RuntimeException e = assertThrows(RuntimeException.class, () -> api.inTransaction(a.tenant(), work));
        Throwable t = e;
        while (t != null && !(t instanceof SQLException)) {
            t = t.getCause();
        }
        assertEquals("42501", t == null ? null : ((SQLException) t).getSQLState(), String.valueOf(e.getMessage()));
    }

    /** Relit toute la chaîne : numéros sans trou, chaque hash recalculé. */
    private static void assertChain(Site site) {
        PostgresAuditStore store = new PostgresAuditStore(api, site.tenant());
        byte[] previous = store.genesis();
        long seq = 0;
        for (AuditEntry e : store.range(1, 100_000)) {
            assertEquals(++seq, e.seq());
            assertArrayEquals(previous, e.prevHash());
            assertArrayEquals(AuditChain.build(seq, e.event(), previous).entryHash(), e.entryHash());
            previous = e.entryHash();
        }
        assertTrue(seq > 0);
    }

    private static AuditEvent event(String actor) {
        return new AuditEvent(Instant.now(), EventType.VERIFICATION_PERFORMED, actor, "VERIFICATION:ok", Result.SUCCESS,
                "none");
    }

    private static byte[] random(int n) {
        byte[] b = new byte[n];
        RANDOM.nextBytes(b);
        return b;
    }

    /** Établissement neuf : tenant et comptes (superutilisateur), puis émetteur et clés par l'outil d'administration. */
    private static Site site(String label) {
        try {
            UUID tenant = UUID.randomUUID();
            UUID clinician = UUID.randomUUID();
            UUID specialist = UUID.randomUUID();
            try (Connection c = db.admin()) {
                try (PreparedStatement ps = c.prepareStatement("INSERT INTO tenant (id, name) VALUES (?, ?)")) {
                    ps.setObject(1, tenant);
                    ps.setString(2, "t-" + tenant.toString().substring(0, 13));
                    ps.executeUpdate();
                }
                for (UUID account : List.of(clinician, specialist)) {
                    try (PreparedStatement ps = c.prepareStatement("INSERT INTO account (id, tenant_id, login, "
                            + "password_phc, roles, etab) VALUES (?, ?, ?, '$argon2id$v=19$m=19456,t=2,p=1$' || repeat('A', 22) || '$' "
                            + "|| repeat('A', 43), ARRAY[?], 'T1')")) {
                        ps.setObject(1, account);
                        ps.setObject(2, tenant);
                        ps.setString(3, "c" + account.toString().substring(0, 8));
                        ps.setString(4, account.equals(clinician) ? "clinicien" : "specialiste");
                        ps.executeUpdate();
                    }
                }
            }
            KeyPair signing = Ed25519.generateKeyPair();
            int kid = admin.inTransaction(tenant, s -> {
                KeyRepository keys = new KeyRepository_(s);
                TenantIssuerRow issuer = new TenantIssuerRow();
                issuer.tenantId = tenant;
                issuer.issuerId = keys.nextIssuerId();
                issuer.label = label;
                keys.insert(issuer);
                KekKeyRow kek = new KekKeyRow();
                kek.kid = keys.nextKid();
                kek.status = "active";
                keys.insert(kek);
                SigningKeyRow key = new SigningKeyRow();
                key.kid = kek.kid;
                key.usage = "signature_w";
                key.publicKey = Ed25519.rawPublicKey(signing.getPublic());
                key.validFrom = Instant.now().minusSeconds(3600);
                keys.insert(key);
                return kek.kid;
            });
            return new Site(tenant, clinician, specialist, kid, signing);
        } catch (SQLException e) {
            throw new IllegalStateException(e);
        }
    }

    private static UUID recipient(Site owner, UUID tenant, UUID subject, String flow) {
        RecipientRow r = new RecipientRow();
        r.id = UUID.randomUUID();
        r.label = "Destinataire";
        r.institution = "Établissement";
        r.flow = flow;
        r.recipientTenantId = tenant;
        r.recipientSubject = subject;
        r.active = true;
        admin.inTransaction(owner.tenant(), s -> {
            new DirectoryRepository_(s).insert(r);
            return null;
        });
        return r.id;
    }

    private static void exchange(Site from, Site to) {
        admin.inTransaction(from.tenant(), s -> {
            new DirectoryRepository_(s).saveExchange(from.tenant(), to.tenant(), "clinique", true);
            return null;
        });
    }

    private static ImageRow newImage(Site site) {
        ImageRow i = new ImageRow();
        i.id = UUID.randomUUID();
        i.caseRef = UUID.randomUUID();
        i.fileId = UUID.randomUUID();
        i.kekKid = site.kid();
        i.sha256 = random(32);
        i.sizeBytes = 1024;
        i.modality = "CT";
        i.pixelRows = 512;
        i.pixelCols = 512;
        i.bitsStored = 12;
        i.pixelRepresentation = 0;
        i.state = "analyse_en_cours";
        i.importedBy = site.clinician();
        return i;
    }

    private static ImageRow image(Site site) {
        ImageRow i = newImage(site);
        images(site, r -> {
            r.insert(i);
            return null;
        });
        return i;
    }

    private static void decide(Site site, UUID image, byte[] mask) {
        RoniDecisionRow d = new RoniDecisionRow();
        d.id = UUID.randomUUID();
        d.imageId = image;
        d.maskSha256 = mask;
        d.profileVersion = 4;
        d.decision = "valider";
        d.noBurnedText = true;
        d.decidedBy = site.clinician();
        images(site, r -> {
            r.insert(d);
            return null;
        });
    }

    /** Émission marquée, prête à être enregistrée, d'une image validée. */
    private static EmissionRow emission(Site site, UUID recipient) {
        ImageRow image = image(site);
        byte[] mask = random(32);
        images(site, r -> r.proposeMask(image.id, mask, 400, (short) 4));
        decide(site, image.id, mask);
        images(site, r -> r.markable(image.id));
        EmissionRow e = new EmissionRow();
        e.id = UUID.randomUUID();
        e.imageId = image.id;
        e.recipientId = recipient;
        e.flow = "clinique";
        e.requestedBy = site.clinician();
        e.fileId = UUID.randomUUID();
        e.kekKid = site.kid();
        e.copySha256 = random(32);
        e.copyUidSha256 = random(32);
        e.signingKid = site.kid();
        e.proofSha256 = random(32);
        e.fCommit = random(16);
        e.tokenVersion = 2;
        e.profileVersion = 4;
        e.effectiveBits = 12;
        e.qimDelta = 64;
        e.bitsStored = 12;
        e.pixelRepresentation = 0;
        e.signedOutput = false;
        return e;
    }

    /** Enregistrement et dépôt dans la même transaction : l'un ne va pas sans l'autre. */
    private static void issue(Site site, EmissionRow e) {
        emissions(site, r -> {
            r.insert(e);
            // Sans dépôt permis, aucun kid n'est rendu : la base doit quand même refuser.
            int kid = r.targets("clinique").stream().filter(t -> t.recipientId().equals(e.recipientId))
                    .map(EmissionRepository.Target::kid).findFirst().orElse(site.kid());
            r.deposit(e.id, "corr-1", UUID.randomUUID(), kid);
            return null;
        });
    }
}
