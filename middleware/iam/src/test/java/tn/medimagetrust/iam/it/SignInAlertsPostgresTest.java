package tn.medimagetrust.iam.it;

import jakarta.persistence.EntityManagerFactory;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.common.audit.AlertPolicy;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.common.limit.RequestFamily;
import tn.medimagetrust.common.limit.UsageLimits;
import tn.medimagetrust.common.tenant.TenantIds;
import tn.medimagetrust.common.watch.ServerErrors;
import tn.medimagetrust.db.testsupport.PostgresSupport;
import tn.medimagetrust.iam.audit.data.RepositoryAuditSink;
import tn.medimagetrust.iam.data.IamPersistence;
import tn.medimagetrust.iam.store.data.RepositoryIamStore;
import tn.medimagetrust.iam.store.data.RepositoryThrottleStore;
import tn.medimagetrust.iam.throttle.ThrottleStore;

import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Alertes sur les comptes (V16) sur PostgreSQL 18, avec les rôles réels : essais répétés, essais répartis, réussite après des
 * refus, inondation, changements de compte. Chaque test a son établissement et ses origines.
 */
@Tag("postgres")
@Tag("SEC02")
@DisplayName("PostgreSQL 18 : alertes sur les comptes, une par cas et par fenêtre, journal borné")
class SignInAlertsPostgresTest {

    private static PostgresSupport db;
    private static String unavailable;
    private static EntityManagerFactory unit;
    private static EntityManagerFactory adminUnit;
    private static RepositoryIamStore admin;
    private static ThrottleStore watch;
    /** Seconde instance d'iam : mêmes base et clé. */
    private static ThrottleStore sibling;
    private static int serial;

    private UUID tenant;
    private Instant now;

    @BeforeAll
    static void open() throws Exception {
        try {
            db = PostgresSupport.open();
        } catch (org.opentest4j.TestAbortedException e) {
            unavailable = e.getMessage();
            return;
        }
        Map<String, String> pool = Map.of("hibernate.connection.pool_size", "8");
        unit = IamPersistence.open(db.jdbcUrl(), db.user("iam"), db.password(), pool);
        adminUnit = IamPersistence.open(db.jdbcUrl(), db.user("admin"), db.password(), pool);
        admin = new RepositoryIamStore(() -> adminUnit);
        KeyGenerator g = KeyGenerator.getInstance("HmacSHA256");
        g.init(256);
        SecretKey key = g.generateKey();
        watch = new RepositoryThrottleStore(() -> unit, () -> key);
        sibling = new RepositoryThrottleStore(() -> unit, () -> key);
    }

    @AfterAll
    static void close() throws Exception {
        for (EntityManagerFactory emf : new EntityManagerFactory[] {unit, adminUnit}) {
            if (emf != null) {
                emf.close();
            }
        }
        if (db != null) {
            db.close();
        }
    }

    @BeforeEach
    void newSite() throws Exception {
        Assumptions.assumeTrue(unavailable == null, unavailable);
        now = Instant.now().truncatedTo(ChronoUnit.MILLIS).minus(Duration.ofHours(12));
        tenant = site();
        sql("DELETE FROM security_counter");
        sql("DELETE FROM server_error_minute");
        sql("DELETE FROM security_alert");
        sql("DELETE FROM audit_refusal_budget");
    }

    private static UUID site() {
        UUID id = UUID.randomUUID();
        admin.createTenant(id, "alertes-" + ++serial);
        return id;
    }

    private static String origin() {
        serial++;
        return "198.51." + serial / 250 + "." + (1 + serial % 250);
    }

    private boolean refused(ThrottleStore store, UUID site, String login, UUID account, String origin) {
        return store.refused(new ThrottleStore.Refusal(String.valueOf(site), login, account == null ? null : account.toString(),
                origin, true), now);
    }

    private static void sql(String sql) throws Exception {
        try (Connection c = db.admin(); PreparedStatement ps = c.prepareStatement(sql)) {
            ps.executeUpdate();
        }
    }

    private static List<String> rows(String sql, Object... values) throws Exception {
        try (Connection c = db.admin(); PreparedStatement ps = c.prepareStatement(sql)) {
            for (int i = 0; i < values.length; i++) {
                ps.setObject(i + 1, values[i]);
            }
            List<String> out = new ArrayList<>();
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    out.add(rs.getString(1));
                }
            }
            return out;
        }
    }

    /** Alertes d'une chaîne depuis le début du test, avec leur compteur : {@code <ressource>=<compteur>}. */
    private List<String> alerts(UUID chain) throws Exception {
        return rows("SELECT l.resource || '=' || a.occurrences FROM audit_log l JOIN security_alert a "
                + "ON a.tenant_id = l.tenant_id AND a.seq = l.seq WHERE l.tenant_id = ? AND l.type = 'ALERT_RAISED' ORDER BY l.seq", chain);
    }

    @Tag("SEC07")
    @Test
    @DisplayName("Essais répétés sur un compte : A1 au cinquième, A1B au vingtième, une alerte chacune, compteur à jour")
    void repeatedOnOneAccount() throws Exception {
        UUID account = UUID.randomUUID();
        for (int i = 1; i <= 4; i++) {
            refused(watch, tenant, "cible", account, origin());
        }
        assertEquals(List.of(), alerts(tenant));
        refused(sibling, tenant, "cible", account, origin());
        assertEquals(List.of("A1:" + account + "=5"), alerts(tenant), "seuil atteint entre deux instances");
        for (int i = 6; i <= 30; i++) {
            refused(watch, tenant, "cible", account, origin());
        }
        assertEquals(List.of("A1:" + account + "=30", "A1B:" + account + "=30"), alerts(tenant));

        now = now.plus(AlertPolicy.ALERT_WINDOW).plusSeconds(1);
        for (int i = 1; i <= 5; i++) {
            refused(watch, tenant, "cible", account, origin());
        }
        assertEquals(3, alerts(tenant).size(), "fenêtre suivante : une nouvelle alerte");
    }

    @Test
    @DisplayName("Essai lent : quatre refus toutes les six minutes, sous A1, vu par A1B")
    void slowGuessing() throws Exception {
        UUID account = UUID.randomUUID();
        for (int i = 0; i < 20; i++) {
            if (i > 0 && i % 4 == 0) {
                now = now.plus(Duration.ofMinutes(6));
            }
            refused(watch, tenant, "lent", account, origin());
        }
        assertEquals(List.of("A1B:" + account + "=20"), alerts(tenant));
    }

    @Test
    @DisplayName("Fautes de frappe : trois refus puis la réussite, plusieurs personnes derrière une adresse : aucune alerte")
    void typosRaiseNothing() throws Exception {
        String shared = origin();
        for (int person = 0; person < 12; person++) {
            UUID account = UUID.randomUUID();
            for (int i = 0; i < 3; i++) {
                refused(watch, tenant, "personne-" + person, account, shared);
            }
            watch.succeeded(tenant, "personne-" + person, account.toString(), shared, now);
        }
        assertEquals(List.of(), alerts(tenant));
        assertEquals(List.of(), alerts(TenantIds.PLATFORM));
    }

    @Test
    @DisplayName("Essais répartis : un essai sur cinq comptes depuis une origine ; pseudonyme de l'origine, jamais l'adresse")
    void spreadOverAccounts() throws Exception {
        String origin = origin();
        for (int i = 0; i < 7; i++) {
            refused(watch, tenant, "compte-" + i, i % 2 == 0 ? UUID.randomUUID() : null, origin);
        }
        String name = "origine." + watch.pseudonym(ThrottleStore.Scope.IP, origin);
        assertEquals(List.of("ORIGIN_FAILURES:" + name + "=7"), alerts(tenant));
        assertEquals(List.of(), alerts(TenantIds.PLATFORM), "un seul établissement visé : il est seul prévenu");
        String everything = String.join(" ", rows("SELECT row_to_json(x)::text FROM (SELECT * FROM audit_log) x"))
                + String.join(" ", rows("SELECT row_to_json(x)::text FROM (SELECT * FROM security_counter) x"))
                + String.join(" ", rows("SELECT row_to_json(x)::text FROM (SELECT * FROM audit_refusal_budget) x"));
        assertFalse(everything.contains(origin), "adresse en clair");
        assertFalse(everything.contains("compte-1"), "identifiant saisi en clair");
    }

    @Test
    @DisplayName("Un essai par établissement depuis une même origine : alerte sur la chaîne de la plateforme")
    void spreadOverSites() throws Exception {
        String origin = origin();
        for (int i = 0; i < AlertPolicy.ORIGIN_ACCOUNTS; i++) {
            refused(watch, site(), "directeur", UUID.randomUUID(), origin);
        }
        assertEquals(1, alerts(TenantIds.PLATFORM).size());
        assertTrue(alerts(TenantIds.PLATFORM).getFirst().startsWith("ORIGIN_FAILURES:origine."));
    }

    @Test
    @DisplayName("Établissement inconnu, absent ou suspendu : chaîne de la plateforme, jamais une autre")
    void unknownSite() throws Exception {
        UUID suspended = site();
        sql("UPDATE tenant SET status = 'suspended' WHERE id = '" + suspended + "'");
        for (UUID declared : new UUID[] {UUID.randomUUID(), null, suspended}) {
            sql("DELETE FROM security_alert");
            for (int i = 0; i < 5; i++) {
                refused(watch, declared, "cible", null, origin());
            }
            List<String> raised = alerts(TenantIds.PLATFORM);
            assertEquals(1, raised.size(), String.valueOf(declared));
            assertTrue(raised.getFirst().matches("A1:inconnu\\.[0-9a-f]{16}=5"), raised.getFirst());
        }
        assertEquals(List.of(), alerts(suspended));
        assertEquals(List.of(), alerts(tenant));
    }

    @Test
    @DisplayName("Réussite juste après une série de refus : alerte propre, sur le compte ou depuis l'origine")
    void successAfterFailures() throws Exception {
        UUID account = UUID.randomUUID();
        for (int i = 0; i < 5; i++) {
            refused(watch, tenant, "forcee", account, origin());
            now = now.plus(Duration.ofMinutes(8));
        }
        assertEquals(List.of(), alerts(tenant), "trop lent pour A1");
        watch.succeeded(tenant, "forcee", account.toString(), origin(), now);
        assertEquals(List.of("SUCCESS_AFTER_FAILURES:" + account + ".cpt=5"), alerts(tenant));
        watch.succeeded(tenant, "forcee", account.toString(), origin(), now.plusSeconds(60));
        assertEquals(1, alerts(tenant).size(), "série terminée : la connexion suivante est ordinaire");

        // Un même mot de passe essayé partout, juste du premier coup sur un compte.
        String origin = origin();
        UUID found = UUID.randomUUID();
        for (int i = 0; i < 5; i++) {
            refused(watch, tenant, "autre-" + i, UUID.randomUUID(), origin);
        }
        watch.succeeded(tenant, "trouvee", found.toString(), origin, now);
        assertEquals("SUCCESS_AFTER_FAILURES:" + found + ".ori=5", alerts(tenant).getLast());
    }

    @Test
    @DisplayName("Refus simultanés : une seule alerte, aucun essai perdu")
    void simultaneous() throws Exception {
        UUID account = UUID.randomUUID();
        try (ExecutorService pool = Executors.newFixedThreadPool(8)) {
            List<Future<Boolean>> all = new ArrayList<>();
            for (int i = 0; i < 16; i++) {
                ThrottleStore instance = i % 2 == 0 ? watch : sibling;
                String origin = origin();
                all.add(pool.submit(() -> refused(instance, tenant, "cible", account, origin)));
            }
            for (Future<Boolean> f : all) {
                f.get();
            }
        }
        assertEquals(List.of("A1:" + account + "=16"), alerts(tenant));
    }

    @Test
    @DisplayName("Inondation : 400 refus, 80 comptes, autant d'origines ; onze alertes par règle, journal borné, rien d'oublié")
    void flood() throws Exception {
        long before = Long.parseLong(rows("SELECT count(*) FROM audit_log WHERE tenant_id = ?", tenant).getFirst());
        int written = 0;
        for (int account = 0; account < 80; account++) {
            for (int i = 0; i < 5; i++) {
                written += refused(watch, tenant, "vague-" + account, null, origin()) ? 1 : 0;
            }
        }
        assertEquals(AlertPolicy.REFUSALS_PER_CHAIN, written);
        List<String> raised = alerts(tenant);
        assertEquals(AlertPolicy.ALERTS_PER_RULE + 1, raised.size());
        assertEquals("A1:autres=70", raised.getLast(), "les autres cas, comptés ensemble");
        long after = Long.parseLong(rows("SELECT count(*) FROM audit_log WHERE tenant_id = ?", tenant).getFirst());
        assertEquals(raised.size(), after - before, "aucune autre écriture de la base");

        // L'alerte la plus grave passe toujours.
        UUID account = UUID.randomUUID();
        for (int i = 0; i < 5; i++) {
            refused(watch, tenant, "vraie-cible", account, origin());
        }
        watch.succeeded(tenant, "vraie-cible", account.toString(), origin(), now);
        assertEquals("SUCCESS_AFTER_FAILURES:" + account + ".cpt=5", alerts(tenant).getLast());

        RepositoryIamStore iam = new RepositoryIamStore(() -> unit);
        iam.sweepWatch(now);
        iam.sweepWatch(now);
        assertEquals(List.of("refusals:105"),
                rows("SELECT resource FROM audit_log WHERE tenant_id = ? AND type = 'REFUSALS_SUMMARY'", tenant),
                "refus non écrits : un seul résumé, au compte exact");
        assertTrue(iam.sweepWatch(now.plus(Duration.ofHours(2))) >= 80);
        assertEquals(List.of("0"), rows("SELECT count(*) FROM security_counter WHERE tenant_id = ?", tenant));
    }

    @Test
    @DisplayName("Une seule origine insistante : trente refus écrits, les autres comptés, le reste de l'établissement au complet")
    void oneOriginDoesNotHideOthers() {
        String origin = origin();
        int written = 0;
        for (int i = 0; i < 100; i++) {
            written += watch.refused(new ThrottleStore.Refusal(tenant.toString(), "x", null, origin, false), now) ? 1 : 0;
        }
        assertEquals(AlertPolicy.REFUSALS_PER_AUTHOR, written);
        assertTrue(refused(watch, tenant, "autre", UUID.randomUUID(), origin()), "un autre refus s'écrit toujours");
        now = now.plus(AlertPolicy.REFUSALS_WINDOW);
        assertTrue(watch.refused(new ThrottleStore.Refusal(tenant.toString(), "x", null, origin, false), now));
    }

    @Test
    @DisplayName("Jetons refusés en masse, sans compte : au plus 300 entrées par quart d'heure sur la plateforme")
    void anonymousTokensAreBounded() throws Exception {
        RepositoryAuditSink sink = new RepositoryAuditSink(() -> unit);
        Clock clock = Clock.fixed(now, java.time.ZoneOffset.UTC);
        String count = "SELECT count(*) FROM audit_log WHERE tenant_id = '" + TenantIds.PLATFORM + "' AND type = 'ACCESS_DENIED'";
        long before = Long.parseLong(rows(count).getFirst());
        for (int i = 0; i < AlertPolicy.REFUSALS_PER_CHAIN + 20; i++) {
            sink.record(AuditEvent.of(TenantIds.PLATFORM, AuditEventType.AUTH_TOKEN_REJECTED, null, null, AuditOutcome.FAILURE,
                    "invalid_token", clock));
        }
        assertEquals(AlertPolicy.REFUSALS_PER_CHAIN, Long.parseLong(rows(count).getFirst()) - before);
    }

    @Tag("SEC07")
    @Tag("SEC10")
    @Test
    @DisplayName("Changements de compte : A5 avec l'événement, par iam comme par les outils ; création ordinaire sans alerte")
    void accountChanges() throws Exception {
        RepositoryAuditSink iam = new RepositoryAuditSink(() -> unit);
        RepositoryAuditSink tools = new RepositoryAuditSink(() -> adminUnit);
        String id = UUID.randomUUID().toString();
        record Change(AuditEventType type, String resource, String reason) {
        }
        for (Change c : List.of(new Change(AuditEventType.ACCOUNT_ADMIN, id + ".new", "account_created"),
                new Change(AuditEventType.PRIVILEGE_CHANGE, id + ".acl", "role_added"),
                new Change(AuditEventType.ACCOUNT_ADMIN, id + ".off", "account_disabled"),
                new Change(AuditEventType.ACCOUNT_ADMIN, id + ".on", "account_enabled"),
                new Change(AuditEventType.ACCOUNT_ADMIN, id + ".cod", "activation_code_issued"))) {
            iam.record(change(c.type(), c.resource(), c.reason()));
        }
        assertEquals(List.of(), alerts(tenant));
        iam.record(change(AuditEventType.PRIVILEGE_CHANGE, id + ".aad", "role_added"));
        iam.record(change(AuditEventType.PRIVILEGE_CHANGE, id + ".asp", "role_granted"));
        iam.record(change(AuditEventType.PRIVILEGE_CHANGE, id + ".rcl", "role_revoked"));
        iam.record(change(AuditEventType.ACCOUNT_ADMIN, id + ".mfa", "mfa_reset"));
        iam.record(change(AuditEventType.ACCOUNT_ADMIN, id + ".pwd", "password_reset"));
        tools.record(change(AuditEventType.ACCOUNT_ADMIN, id, "mfa_reset"));
        tools.record(change(AuditEventType.ACCOUNT_ADMIN, id, "admin_enabled"));
        assertEquals(List.of("A5:" + id + ".aad=1", "A5:" + id + ".asp=1", "A5:" + id + ".rcl=1", "A5:" + id + ".mfa=2",
                "A5:" + id + ".pwd=1", "A5:" + id + ".on=1"), alerts(tenant));
    }

    private AuditEvent change(AuditEventType type, String resource, String reason) {
        return new AuditEvent(tenant, type, now, "corr-" + serial, "admin-1", resource, AuditOutcome.SUCCESS, reason);
    }

    @Test
    @DisplayName("Alerte impossible à écrire : ni l'événement ni l'alerte n'existent ; réussite refusée si les compteurs sont en panne")
    void failsClosed() throws Exception {
        sql("REVOKE EXECUTE ON FUNCTION security_alert(TEXT, TEXT, TEXT, INTEGER, INTERVAL, INTEGER, TEXT, TIMESTAMPTZ) FROM iam_app");
        try {
            RepositoryAuditSink sink = new RepositoryAuditSink(() -> unit);
            assertThrows(IllegalStateException.class,
                    () -> sink.record(change(AuditEventType.ACCOUNT_ADMIN, UUID.randomUUID() + ".mfa", "mfa_reset")));
            assertEquals(List.of("0"), rows("SELECT count(*) FROM audit_log WHERE tenant_id = ?", tenant));
        } finally {
            sql("GRANT EXECUTE ON FUNCTION security_alert(TEXT, TEXT, TEXT, INTEGER, INTERVAL, INTEGER, TEXT, TIMESTAMPTZ) TO iam_app");
        }
        ThrottleStore down = new RepositoryThrottleStore(() -> {
            throw new IllegalStateException("base absente");
        }, () -> null);
        assertThrows(RuntimeException.class, () -> down.succeeded(tenant, "x", "y", "192.0.2.1", now));
    }

    @Test
    @DisplayName("Droits d'iam : il compte les requêtes d'administration dans la table d'api ; au-delà de la limite, attente")
    void administrationIsLimited() {
        UsageLimits limits = new UsageLimits(new DataSessions(() -> unit), Clock.fixed(now, java.time.ZoneOffset.UTC));
        UUID administrator = UUID.randomUUID();
        for (int i = 0; i < RequestFamily.ADMINISTRATION.limit(); i++) {
            assertTrue(limits.take(tenant, administrator, RequestFamily.ADMINISTRATION, false).isEmpty());
        }
        assertEquals(Duration.ofMinutes(1),
                limits.take(tenant, administrator, RequestFamily.ADMINISTRATION, false).orElseThrow());
        assertThrows(RuntimeException.class, () -> limits.takeImport(tenant, administrator, 1), "import : api seulement");
    }

    @Tag("SEC-R04")
    @Test
    @DisplayName("SEC-R04 : droits d'iam : ses réponses 5xx sont comptées en base, à part de celles d'api, et lèvent l'alerte")
    void serverErrorsOfIam() throws Exception {
        Clock clock = Clock.fixed(now, java.time.ZoneOffset.UTC);
        ServerErrors errors = new ServerErrors(new DataSessions(() -> unit), "iam", clock, Runnable::run);
        new ServerErrors(new DataSessions(() -> unit), "api", clock, Runnable::run).count(500);
        for (int i = 0; i < 4; i++) {
            errors.count(503);
        }
        errors.watch();
        assertEquals(List.of("0"), rows("SELECT count(*) FROM security_alert WHERE rule = 'SERVER_ERRORS'"));
        errors.count(500);
        errors.watch();
        assertEquals(List.of("SERVER_ERRORS:iam.5"), rows("SELECT l.resource FROM security_alert a JOIN audit_log l "
                + "ON l.tenant_id = a.tenant_id AND l.seq = a.seq WHERE a.rule = 'SERVER_ERRORS'"));
    }

    @Test
    @DisplayName("Tables fermées aux comptes de l'application : ni lecture ni écriture directe par iam, compteurs lisibles par api seulement")
    void tablesAreClosed() throws Exception {
        for (String role : List.of("iam", "api", "admin")) {
            try (Connection c = db.dataSource(role).getConnection()) {
                for (String statement : List.of("DELETE FROM security_alert", "UPDATE security_alert SET occurrences = 1",
                        "SELECT * FROM security_counter", "SELECT * FROM server_error_minute", "DELETE FROM audit_refusal_budget",
                        "SELECT security_alert_raise(NULL, 'A1', NULL, '', 1, interval '1 hour', 1, '-', now())")) {
                    java.sql.SQLException e = assertThrows(java.sql.SQLException.class, () -> {
                        try (PreparedStatement ps = c.prepareStatement(statement)) {
                            ps.execute();
                        }
                    }, role + " : " + statement);
                    assertEquals("42501", e.getSQLState(), role + " : " + statement);
                }
            }
        }
    }
}
