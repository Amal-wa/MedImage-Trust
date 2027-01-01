package tn.medimagetrust.api.rest;

import jakarta.json.Json;
import jakarta.json.JsonObject;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import org.jboss.resteasy.core.ResteasyContext;
import org.jboss.resteasy.mock.MockDispatcherFactory;
import org.jboss.resteasy.mock.MockHttpRequest;
import org.jboss.resteasy.mock.MockHttpResponse;
import org.jboss.resteasy.spi.Dispatcher;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.medimagetrust.api.TestPlatform;
import tn.medimagetrust.api.journal.AnchorVolumes;
import tn.medimagetrust.api.journal.JournalService;
import tn.medimagetrust.api.policy.PolicyService;
import tn.medimagetrust.common.audit.AlertPolicy;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.common.limit.ImportQuota;
import tn.medimagetrust.common.limit.RequestFamily;
import tn.medimagetrust.common.limit.UsageLimits;
import tn.medimagetrust.common.limit.UsagePolicy;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.security.TokenSecurityContext;
import tn.medimagetrust.common.tenant.TenantIds;

import java.io.ByteArrayInputStream;
import java.io.StringReader;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.function.Supplier;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Limites par compte et quotas d'import (V17), avec le rôle réel d'api, requêtes simultanées et deux instances comprises. */
@Tag("postgres")
@Tag("SEC08")
@DisplayName("PostgreSQL 18 : limites par compte, quotas d'import, alertes de dépassement")
class UsageLimitsPostgresTest {

    private static final Instant NOON = Instant.parse("2026-12-10T12:00:00Z");
    private static final long MIB = 1024 * 1024;

    private static TestPlatform platform;

    @TempDir
    java.nio.file.Path dir;
    private UUID tenant;
    private UUID account;

    @BeforeAll
    static void open() throws Exception {
        platform = new TestPlatform();
    }

    @AfterAll
    static void close() throws Exception {
        platform.close();
    }

    @BeforeEach
    void site() throws Exception {
        platform.reset(dir);
        tenant = platform.site();
        account = UUID.randomUUID();
    }

    /** Une instance d'api à cette heure : rien n'est gardé dans l'objet. */
    private static UsageLimits at(Instant now) {
        return new UsageLimits(platform.api, Clock.fixed(now, ZoneOffset.UTC));
    }

    private boolean accepted(Instant now, RequestFamily family) {
        return at(now).take(tenant, account, family, false).isEmpty();
    }

    private List<String> alerts() throws Exception {
        String all = platform.value("SELECT coalesce(string_agg(l.resource || '=' || a.occurrences, ' ' ORDER BY l.seq), '') "
                + "FROM audit_log l JOIN security_alert a ON a.tenant_id = l.tenant_id AND a.seq = l.seq WHERE l.tenant_id = ?", tenant);
        return all.isEmpty() ? List.of() : List.of(all.split(" "));
    }

    /** Lance {@code requests} requêtes, huit à la fois (une connexion chacune) ; rend le nombre de requêtes acceptées. */
    private static int together(int requests, Supplier<Boolean> work) throws Exception {
        CountDownLatch start = new CountDownLatch(1);
        try (ExecutorService pool = Executors.newFixedThreadPool(Math.min(requests, 8))) {
            List<Future<Boolean>> all = new ArrayList<>();
            for (int i = 0; i < requests; i++) {
                all.add(pool.submit(() -> {
                    start.await();
                    return work.get();
                }));
            }
            start.countDown();
            int accepted = 0;
            for (Future<Boolean> f : all) {
                accepted += f.get() ? 1 : 0;
            }
            return accepted;
        }
    }

    @Test
    @DisplayName("Chaque famille a sa limite, par compte ; attente donnée, puis la fenêtre suivante repart de zéro")
    void perAccountAndFamily() {
        for (RequestFamily family : RequestFamily.values()) {
            for (int i = 0; i < family.limit(); i++) {
                assertTrue(accepted(NOON, family), family + " " + i);
            }
            assertEquals(Duration.ofSeconds(50), at(NOON.plusSeconds(10)).take(tenant, account, family, false).orElseThrow(),
                    family.name());
        }
        assertTrue(at(NOON).take(tenant, UUID.randomUUID(), RequestFamily.CHECK, false).isEmpty(), "un autre compte n'est pas touché");
        assertTrue(accepted(NOON.plus(UsagePolicy.WINDOW), RequestFamily.CHECK));
    }

    @Test
    @DisplayName("Requêtes simultanées sur deux instances : jamais plus que la limite")
    void simultaneousRequests() throws Exception {
        UsageLimits a = at(NOON);
        UsageLimits b = at(NOON);
        int limit = RequestFamily.EMISSION.limit();
        java.util.concurrent.atomic.AtomicInteger n = new java.util.concurrent.atomic.AtomicInteger();
        assertEquals(limit, together(limit * 2, () -> (n.getAndIncrement() % 2 == 0 ? a : b)
                .take(tenant, account, RequestFamily.EMISSION, false).isEmpty()));
    }

    @Test
    @DisplayName("Dépassement répété : une alerte au cinquième refus, avec son compteur ; un refus isolé n'alerte personne")
    void repeatedRefusals() throws Exception {
        for (int i = 0; i < RequestFamily.CHECK.limit(); i++) {
            accepted(NOON, RequestFamily.CHECK);
        }
        for (int i = 1; i < UsagePolicy.REFUSALS_BEFORE_ALERT; i++) {
            assertFalse(accepted(NOON, RequestFamily.CHECK));
        }
        assertEquals(List.of(), alerts());
        for (int i = 0; i < 40; i++) {
            assertFalse(accepted(NOON, RequestFamily.CHECK));
        }
        assertEquals(List.of("LIMIT_EXCEEDED:" + account + ".controle=44"), alerts());
    }

    @Tag("SEC-A05")
    @Test
    @DisplayName("Quotas du compte et de l'établissement, en nombre et en volume ; minuit UTC remet à zéro")
    void importQuotas() throws Exception {
        PolicyService policy = new PolicyService(platform.api);
        MedImagePrincipal admin = TestPlatform.principal(tenant, Roles.ADMINISTRATEUR);
        policy.setQuota(admin, ImportQuota.FILES_PER_ACCOUNT, 2);
        policy.setQuota(admin, ImportQuota.FILES_PER_TENANT, 3);
        UUID other = UUID.randomUUID();
        assertTrue(at(NOON).takeImport(tenant, account, MIB).isEmpty());
        assertTrue(at(NOON).takeImport(tenant, account, MIB).isEmpty());
        assertEquals(Duration.ofHours(12), at(NOON).takeImport(tenant, account, MIB).orElseThrow(), "jusqu'à minuit UTC");
        assertTrue(at(NOON).takeImport(tenant, other, MIB).isEmpty(), "un refus ne consomme pas le quota de l'établissement");
        assertFalse(at(NOON).takeImport(tenant, other, MIB).isEmpty(), "établissement : trois fichiers");
        assertTrue(at(NOON.plus(Duration.ofHours(12))).takeImport(tenant, account, MIB).isEmpty());

        policy.setQuota(admin, ImportQuota.FILES_PER_ACCOUNT, 100);
        policy.setQuota(admin, ImportQuota.FILES_PER_TENANT, 100);
        policy.setQuota(admin, ImportQuota.MIB_PER_ACCOUNT, 80);
        Instant next = NOON.plus(Duration.ofDays(2));
        assertTrue(at(next).takeImport(tenant, account, 50 * MIB).isEmpty());
        assertFalse(at(next).takeImport(tenant, account, 30 * MIB + 1).isEmpty(), "un octet de trop");
        assertTrue(at(next).takeImport(tenant, account, 30 * MIB).isEmpty(), "exactement le quota");
    }

    @Tag("SEC-A05")
    @Test
    @DisplayName("Deux imports simultanés pour la dernière place : un seul passe, en nombre comme en volume")
    void simultaneousImports() throws Exception {
        PolicyService policy = new PolicyService(platform.api);
        MedImagePrincipal admin = TestPlatform.principal(tenant, Roles.ADMINISTRATEUR);
        policy.setQuota(admin, ImportQuota.FILES_PER_ACCOUNT, 1);
        assertEquals(1, together(2, () -> at(NOON).takeImport(tenant, account, MIB).isEmpty()));

        policy.setQuota(admin, ImportQuota.FILES_PER_ACCOUNT, 100);
        policy.setQuota(admin, ImportQuota.MIB_PER_TENANT, 80);
        Instant next = NOON.plus(Duration.ofDays(1));
        assertEquals(1, together(8, () -> at(next).takeImport(tenant, UUID.randomUUID(), 50 * MIB).isEmpty()),
                "huit comptes, une seule place dans l'établissement");
    }

    @Test
    @DisplayName("Redémarrage : une nouvelle connexion à la base retrouve les compteurs")
    void survivesRestart() throws Exception {
        for (int i = 0; i < RequestFamily.IMPORT.limit(); i++) {
            accepted(NOON, RequestFamily.IMPORT);
        }
        try (TestPlatform.Instance restarted = platform.restarted()) {
            assertFalse(new UsageLimits(restarted.sessions(), Clock.fixed(NOON, ZoneOffset.UTC))
                    .take(tenant, account, RequestFamily.IMPORT, false).isEmpty());
        }
    }

    @Test
    @DisplayName("Quota changé : événement et alerte A5 ; même valeur, rien ; hors bornes, refusé aussi par la base")
    void quotaChange() throws Exception {
        PolicyService policy = new PolicyService(platform.api);
        MedImagePrincipal admin = TestPlatform.principal(tenant, Roles.ADMINISTRATEUR);
        assertEquals(200, policy.quotas(admin).get(ImportQuota.FILES_PER_ACCOUNT));
        assertEquals(200, policy.setQuota(admin, ImportQuota.FILES_PER_ACCOUNT, 200), "valeur par défaut : inchangée");
        String count = "SELECT count(*) FROM audit_log WHERE tenant_id = ? AND type IN ('ROLE_CHANGE', 'ALERT_RAISED') "
                + "AND (resource LIKE 'policy_%' OR resource = 'A5')";
        assertEquals("0", platform.value(count, tenant));
        assertEquals(500, policy.setQuota(admin, ImportQuota.FILES_PER_ACCOUNT, 500));
        assertEquals("2", platform.value(count, tenant));
        assertThrows(IllegalArgumentException.class, () -> policy.setQuota(admin, ImportQuota.FILES_PER_ACCOUNT, 2_001));
        for (ImportQuota q : ImportQuota.values()) {
            for (int bad : new int[] {q.min() - 1, q.max() + 1}) {
                assertThrows(RuntimeException.class, () -> platform.api.inTransaction(tenant, s ->
                        new tn.medimagetrust.api.data.DirectoryRepository_(s).setQuota(q, bad, "admin", "corr-1")), q + " " + bad);
            }
            for (int good : new int[] {q.min(), q.max()}) {
                assertEquals(good, policy.setQuota(admin, q, good));
            }
        }
    }

    // ---------------------------------------------------------------------------------------------- par HTTP

    /** Mêmes chemin et méthode que l'émission clinique ; ne doit pas être atteinte au-delà de la limite. */
    @Path("/emissions")
    public static final class Emissions {
        private int reached;

        @POST
        public String emit() {
            reached++;
            return "{}";
        }
    }

    private Dispatcher server(Object resource, UsageLimits limits) {
        Dispatcher d = MockDispatcherFactory.createDispatcher();
        d.getProviderFactory().register(new jakarta.ws.rs.container.ContainerRequestFilter() {
            @Override
            public void filter(jakarta.ws.rs.container.ContainerRequestContext request) {
                request.setSecurityContext(new TokenSecurityContext(new MedImagePrincipal(account.toString(), tenant,
                        java.util.Set.of(Roles.CLINICIEN), null, null, List.of(), "jti"), true));
            }
        }, jakarta.ws.rs.Priorities.AUTHENTICATION);
        d.getProviderFactory().register(new UsageLimitFilter(limits, Clock.systemUTC()));
        d.getRegistry().addSingletonResource(resource);
        return d;
    }

    private static MockHttpResponse emit(Dispatcher d, ByteArrayInputStream body) throws Exception {
        MockHttpResponse response = new MockHttpResponse();
        ResteasyContext.clearContextData();
        d.invoke(MockHttpRequest.post("http://localhost/emissions").content(body).header("Content-Type", "application/json"), response);
        return response;
    }

    @Test
    @DisplayName("Émission clinique au-delà de la limite : 429 typé, délai, corps non traité ; alerte dès le premier refus, visible à l'écran")
    void limitedEmissionIsNeverSilent() throws Exception {
        Emissions emissions = new Emissions();
        Dispatcher d = server(emissions, at(NOON));
        for (int i = 0; i < RequestFamily.EMISSION.limit(); i++) {
            assertEquals(200, emit(d, new ByteArrayInputStream(new byte[2])).getStatus());
        }
        assertEquals(List.of(), alerts());
        for (int i = 0; i < 3; i++) {
            ByteArrayInputStream body = new ByteArrayInputStream(new byte[2]);
            MockHttpResponse r = emit(d, body);
            assertEquals(429, r.getStatus());
            assertEquals("60", String.valueOf(r.getOutputHeaders().getFirst("Retry-After")));
            assertTrue(r.getContentAsString().contains("urn:medimage:problem:rate-limited"), r.getContentAsString());
            assertEquals(0, body.available(), "corps jeté");
        }
        assertEquals(RequestFamily.EMISSION.limit(), emissions.reached);
        JsonObject alert = shownAlerts().getFirst();
        assertEquals("EMISSION_LIMITED", alert.getString("regle"));
        assertEquals(account.toString(), alert.getString("detail"));
        assertEquals(3, alert.getInt("occurrences"));
        assertEquals("haute", alert.getString("gravite"));
    }

    /** Alertes telles que {@code GET /api/alertes} les rend au responsable sécurité de l'établissement. */
    private List<JsonObject> shownAlerts() {
        AlertResource resource = new AlertResource(new JournalService(platform.api, platform.keks,
                new AnchorVolumes(platform.files(), name -> null), Clock.systemUTC()));
        String page = resource.listerAlertes(new TokenSecurityContext(TestPlatform.principal(tenant, Roles.RESPONSABLE_SECURITE), true),
                null, null, null, null, null, null);
        return Json.createReader(new StringReader(page)).readObject().getJsonArray("elements").getValuesAs(JsonObject.class);
    }

    @Test
    @DisplayName("Compteurs illisibles : 503, la requête n'est pas traitée")
    void failsClosed() throws Exception {
        Emissions emissions = new Emissions();
        DataSessions down = new DataSessions(() -> {
            throw new IllegalStateException("base absente");
        });
        assertEquals(503, emit(server(emissions, new UsageLimits(down, Clock.systemUTC())), new ByteArrayInputStream(new byte[2])).getStatus());
        assertEquals(0, emissions.reached);
    }

    @Test
    @DisplayName("Refus de connexion comptés par iam : l'alerte est visible par GET /api/alertes, avec son compteur")
    void signInAlertsAreShown() throws Exception {
        for (int i = 0; i < 7; i++) {
            platform.sql("DO $do$ BEGIN PERFORM login_refused('" + tenant + "', sha256('compte'), sha256('origine'), '" + account
                    + "', 'origine.0011223344556677', true, " + AlertPolicy.ACCOUNT_FAILURES + ", interval '5 minutes', "
                    + AlertPolicy.ACCOUNT_FAILURES_SLOW + ", interval '1 hour', " + AlertPolicy.ORIGIN_ACCOUNTS
                    + ", 10, 30, 300, interval '15 minutes', 'corr-1', now()); END $do$");
        }
        JsonObject alert = shownAlerts().getFirst();
        assertEquals("A1", alert.getString("regle"));
        assertEquals(account.toString(), alert.getString("detail"));
        assertEquals(7, alert.getInt("occurrences"));
        assertFalse(alert.getString("derniereFois").isEmpty());
    }

    @Test
    @DisplayName("Jetons refusés en masse vers api : journal de la plateforme borné ; un accès refusé isolé s'écrit toujours")
    void refusedTokensAreBounded() throws Exception {
        AuditChainSink sink = new AuditChainSink();
        sink.persistence = new tn.medimagetrust.api.data.ApiPersistence() {
            @Override
            public DataSessions sessions() {
                return platform.api;
            }
        };
        platform.sql("DELETE FROM audit_refusal_budget");
        String count = "SELECT count(*) FROM audit_log WHERE tenant_id = ? AND type = 'ACCESS_DENIED'";
        long before = Long.parseLong(platform.value(count, TenantIds.PLATFORM));
        for (int i = 0; i < AlertPolicy.REFUSALS_PER_CHAIN + 10; i++) {
            sink.record(AuditEvent.of(TenantIds.PLATFORM, AuditEventType.AUTH_TOKEN_REJECTED, null, null, AuditOutcome.FAILURE,
                    "invalid_token", Clock.systemUTC()));
        }
        assertEquals(AlertPolicy.REFUSALS_PER_CHAIN, Long.parseLong(platform.value(count, TenantIds.PLATFORM)) - before);
        sink.record(AuditEvent.of(tenant, AuditEventType.ACCESS_DENIED, account.toString(), "listerCles", AuditOutcome.FAILURE,
                "role_denied", Clock.systemUTC()));
        assertEquals("1", platform.value(count, tenant));
    }
}
