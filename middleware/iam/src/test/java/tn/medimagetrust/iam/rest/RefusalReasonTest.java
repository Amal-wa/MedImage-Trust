package tn.medimagetrust.iam.rest;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.token.Base64Url;
import tn.medimagetrust.iam.oauth.Pkce;
import tn.medimagetrust.iam.oauth.RefusalReason;
import tn.medimagetrust.iam.testsupport.IamFixture;
import tn.medimagetrust.iam.testsupport.LogCapture;
import tn.medimagetrust.iam.testsupport.TestSupport;
import tn.medimagetrust.iam.throttle.ThrottlePolicy;
import tn.medimagetrust.iam.throttle.ThrottleStore;

import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Refus diagnosticables côté serveur, sans rien révéler au client. Pour chaque raison d'un refus d'identification
 * ({@code access_denied}) : même {@code Location}, mêmes en-têtes, aucun corps, un seul Argon2id ; la raison
 * précise n'apparaît que dans la ligne de journal ({@code raison=CODE}, identifiant échappé, adresse IP pseudonyme,
 * corrélation) et dans l'événement d'audit {@code LOGIN_REFUSED} (motif en minuscules). Jamais de mot de passe, de
 * code TOTP, de code de secours ni d'adresse IP en clair dans le journal.
 */
@DisplayName("Refus de connexion : raison précise dans le journal et l'audit seulement, réponse identique")
class RefusalReasonTest {

    private static final AtomicInteger IP = new AtomicInteger(1);
    private static final String STATE = "etat-raison-0123456789";

    private IamFixture f;
    private OAuthResource oauth;

    @BeforeEach
    void setUp() {
        f = new IamFixture();
        oauth = new OAuthResource(f.components, f.clock);
    }

    private static String freshIp() {
        int n = IP.getAndIncrement();
        return "203.0." + ((n >> 8) & 0xff) + "." + (n & 0xff);
    }

    private static String challenge() {
        byte[] b = new byte[32];
        new SecureRandom().nextBytes(b);
        return Pkce.challengeOf(Base64Url.encode(b));
    }

    /** Une tentative : sa réponse, l'adresse utilisée et les secrets saisis (pour vérifier qu'ils ne fuient pas). */
    private record Attempt(Response response, String ip, List<String> secrets, long argon2id) {
    }

    private Attempt authorize(String tenant, String login, String password, String totp, String recovery) {
        String ip = freshIp();
        MultivaluedMap<String, String> form = TestSupport.form("response_type", "code", "client_id",
                IamFixture.CLIENT_ID, "redirect_uri", IamFixture.REDIRECT, "state", STATE, "code_challenge",
                challenge(), "code_challenge_method", "S256", "tenant", tenant, "username", login, "password",
                password, "totp", totp, "recovery_code", recovery);
        List<String> secrets = new ArrayList<>();
        for (String s : new String[] {password, totp, recovery}) {
            if (s != null) {
                secrets.add(s);
            }
        }
        long before = f.hasher.computations();
        Response response = oauth.authorize(form, TestSupport.connection(ip));
        return new Attempt(response, ip, secrets, f.hasher.computations() - before);
    }

    private static String headers(Response r) {
        Map<String, List<Object>> m = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        m.putAll(r.getHeaders());
        return m.toString();
    }

    @Test
    @DisplayName("Onze raisons d'un refus d'identification : réponse identique, raison dans le journal et l'audit seulement")
    void sameResponseReasonOnlyServerSide() {
        String tenant = f.tenant.toString();
        IamFixture.TestAccount bob = f.createAccount("bob-h1", List.of(Roles.CLINICIEN));
        IamFixture.TestAccount carol = f.createAccount("carol-h1", List.of(Roles.CLINICIEN));
        IamFixture.TestAccount dave = f.createAccount("dave-h1", List.of(Roles.CLINICIEN));
        IamFixture.TestAccount erin = f.createAccount("erin-h1", List.of(Roles.CLINICIEN));
        IamFixture.TestAccount frank = f.createAccount("frank-h1", List.of(Roles.CLINICIEN));
        IamFixture.TestAccount alice = f.createAccount("alice-h1", List.of(Roles.CLINICIEN));
        UUID suspended = f.newTenant("hopital-suspendu-raisons");
        IamFixture.TestAccount gina = f.createAccount(suspended, "gina-h2", List.of(Roles.CLINICIEN));
        f.store.suspendTenant(suspended);
        // Comptes confirmés (première connexion TOTP réussie) : alice (rejeu ensuite), dave (code de secours faux).
        String aliceCode = f.totpNow(alice);
        assertEquals(303, authorize(tenant, alice.login(), alice.passwordText(), aliceCode, null).response()
                .getStatus());
        assertEquals(303, authorize(tenant, dave.login(), dave.passwordText(), f.totpNow(dave), null).response()
                .getStatus());
        f.store.setDisabled(f.tenant, erin.id(), true, f.clock.instant());
        f.store.saveThrottle(f.tenant, frank.id(), new ThrottlePolicy.State(5, f.clock.instant(), 1,
                f.clock.instant().plus(Duration.ofMinutes(5))));
        String wrongTotp = "000000".equals(f.totpNow(carol)) ? "111111" : "000000";

        Map<RefusalReason, Attempt> cases = new LinkedHashMap<>();
        try (LogCapture log = new LogCapture()) {
            int events = f.audit.events.size();
            cases.put(RefusalReason.BAD_PASSWORD, authorize(tenant, bob.login(), f.randomPasswordText(), "123456",
                    null));
            cases.put(RefusalReason.UNKNOWN_LOGIN, authorize(tenant, "compte-inconnu", f.randomPasswordText(),
                    "123456", null));
            cases.put(RefusalReason.TENANT_UNKNOWN, authorize(UUID.randomUUID().toString(), bob.login(),
                    bob.passwordText(), f.totpNow(bob), null));
            cases.put(RefusalReason.TENANT_SUSPENDED, authorize(suspended.toString(), gina.login(),
                    gina.passwordText(), f.totpNow(gina), null));
            cases.put(RefusalReason.BAD_TOTP, authorize(tenant, carol.login(), carol.passwordText(), wrongTotp, null));
            cases.put(RefusalReason.ACCOUNT_PENDING, authorize(tenant, carol.login(), carol.passwordText(), null,
                    null));
            cases.put(RefusalReason.RECOVERY_ON_PENDING, authorize(tenant, carol.login(), carol.passwordText(), null,
                    carol.recoveryCodes().getFirst()));
            cases.put(RefusalReason.TOTP_REPLAY, authorize(tenant, alice.login(), alice.passwordText(), aliceCode,
                    null));
            cases.put(RefusalReason.BAD_RECOVERY, authorize(tenant, dave.login(), dave.passwordText(), null,
                    "ABCDE-FGHJK"));
            cases.put(RefusalReason.ACCOUNT_DISABLED, authorize(tenant, erin.login(), erin.passwordText(),
                    f.totpNow(erin), null));
            cases.put(RefusalReason.LOCKED, authorize(tenant, frank.login(), frank.passwordText(), f.totpNow(frank),
                    null));

            // Un seul Argon2id (mot de passe) par refus ; code de secours faux : en plus, un par code non utilisé
            // (comparaison avec chacun, après un mot de passe juste seulement : comportement existant).
            for (Map.Entry<RefusalReason, Attempt> e : cases.entrySet()) {
                long expected = e.getKey() == RefusalReason.BAD_RECOVERY ? 1 + dave.recoveryCodes().size() : 1;
                assertEquals(expected, e.getValue().argon2id(), "Argon2id : " + e.getKey());
            }
            Attempt reference = cases.get(RefusalReason.BAD_PASSWORD);
            assertEquals("access_denied", TestSupport.authorizeError(reference.response()));
            List<String> lines = log.lines();
            List<AuditEvent> written = f.audit.events.subList(events, f.audit.events.size());
            assertEquals(cases.size(), written.size(), "un événement d'audit par refus");
            int i = 0;
            for (Map.Entry<RefusalReason, Attempt> e : cases.entrySet()) {
                RefusalReason reason = e.getKey();
                Response r = e.getValue().response();
                // Réponse : identique pour toute raison, sans la raison.
                assertEquals(reference.response().getStatus(), r.getStatus(), reason.name());
                assertEquals(headers(reference.response()), headers(r), reason.name());
                assertNull(r.getEntity(), reason.name());
                String response = headers(r).toLowerCase(Locale.ROOT);
                assertFalse(response.contains(reason.name().toLowerCase(Locale.ROOT)), "raison dans la réponse");
                // Journal : une ligne par refus, avec la raison, l'adresse pseudonyme et la corrélation.
                String line = lines.stream().filter(l -> l.contains("raison=" + reason.name() + " ")).findFirst()
                        .orElseThrow(() -> new AssertionError("ligne de journal absente : " + reason));
                assertTrue(line.startsWith("[corr="), line);
                assertTrue(line.contains("Refus /oauth/authorize"), line);
                String pseudonym = f.throttle.pseudonym(ThrottleStore.Scope.IP, e.getValue().ip());
                assertTrue(line.contains("ip=" + pseudonym), line);
                assertFalse(line.contains(e.getValue().ip()), "adresse IP en clair : " + line);
                for (String secret : e.getValue().secrets()) {
                    assertFalse(line.contains(secret), reason + " : secret dans le journal");
                }
                // Audit : événement dédié, raison en motif.
                AuditEvent event = written.get(i++);
                assertEquals(AuditEventType.LOGIN_REFUSED, event.type(), reason.name());
                assertEquals(reason.auditReason(), event.reason(), reason.name());
            }
            assertEquals(cases.size(), lines.stream().filter(l -> l.contains("raison=")).count(),
                    "une ligne de journal par refus");
        }
    }

    @Test
    @DisplayName("Refus de /oauth/token : raison dans le journal et l'audit (TOKEN_REFUSED), réponse générique")
    void tokenRefusalsLogged() {
        try (LogCapture log = new LogCapture()) {
            int events = f.audit.events.size();
            Response bad = oauth.token(TestSupport.form("grant_type", "authorization_code", "client_id",
                    IamFixture.CLIENT_ID, "code", "v4.local.faux", "redirect_uri", IamFixture.REDIRECT,
                    "code_verifier", "x".repeat(43)), TestSupport.headers());
            assertEquals("{\"error\":\"invalid_grant\"}", bad.getEntity());
            Response origin = oauth.token(TestSupport.form("grant_type", "refresh_token", "client_id",
                    IamFixture.CLIENT_ID), TestSupport.headers("Origin", "https://admin.medimage.test"));
            assertEquals(403, origin.getStatus());
            Response grant = oauth.token(TestSupport.form("grant_type", "password", "client_id",
                    IamFixture.CLIENT_ID), TestSupport.headers());
            assertEquals("{\"error\":\"unsupported_grant_type\"}", grant.getEntity());
            List<AuditEvent> written = f.audit.events.subList(events, f.audit.events.size());
            assertEquals(List.of("bad_code", "forbidden_origin", "bad_grant_type"),
                    written.stream().map(AuditEvent::reason).toList());
            assertTrue(written.stream().allMatch(e -> e.type() == AuditEventType.TOKEN_REFUSED));
            for (String code : new String[] {"BAD_CODE", "FORBIDDEN_ORIGIN", "BAD_GRANT_TYPE"}) {
                assertTrue(log.lines().stream().anyMatch(l -> l.contains("Refus /oauth/token : raison=" + code + " ")),
                        code);
            }
            for (Response r : new Response[] {bad, origin, grant}) {
                String all = (r.getEntity() + headers(r)).toLowerCase(Locale.ROOT);
                assertFalse(all.contains("bad_code") || all.contains("forbidden_origin") || all.contains("bad_grant"));
            }
        }
    }

    @Test
    @DisplayName("Rafraîchissement sans cookie : NO_REFRESH au journal, sans audit ; cookie en double : BAD_REFRESH audité")
    void refreshWithoutCookie() {
        try (LogCapture log = new LogCapture()) {
            int events = f.audit.events.size();
            Response none = oauth.token(TestSupport.form("grant_type", "refresh_token", "client_id",
                    IamFixture.CLIENT_ID), TestSupport.headers("Origin", IamFixture.ORIGIN));
            assertEquals(events, f.audit.events.size(), "visiteur sans session : aucun événement d'audit");
            assertTrue(log.lines().stream().anyMatch(l -> l.contains("Refus /oauth/token : raison=NO_REFRESH ")));
            Response twice = oauth.token(TestSupport.form("grant_type", "refresh_token", "client_id",
                    IamFixture.CLIENT_ID), TestSupport.headers("Origin", IamFixture.ORIGIN, "Cookie",
                    "__Host-mit-refresh=a; __Host-mit-refresh=b"));
            List<AuditEvent> written = f.audit.events.subList(events, f.audit.events.size());
            assertEquals(List.of("bad_refresh"), written.stream().map(AuditEvent::reason).toList());
            assertEquals(none.getStatus(), twice.getStatus());
            assertEquals(none.getEntity(), twice.getEntity());
            assertEquals("{\"error\":\"invalid_grant\"}", none.getEntity());
        }
    }
}
