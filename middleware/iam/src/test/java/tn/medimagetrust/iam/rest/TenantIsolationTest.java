package tn.medimagetrust.iam.rest;

import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.container.ResourceInfo;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.NewCookie;
import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.security.AttributeAuthorizationFilter;
import tn.medimagetrust.common.security.FingerprintCookie;
import tn.medimagetrust.common.security.RequireAttribute;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.tenant.TenantIds;
import tn.medimagetrust.common.token.AccessTokenClaims;
import tn.medimagetrust.common.token.AccessTokenVerifier;
import tn.medimagetrust.common.token.Base64Url;
import tn.medimagetrust.iam.oauth.Pkce;
import tn.medimagetrust.iam.oauth.Tenant;
import tn.medimagetrust.iam.testsupport.IamFixture;
import tn.medimagetrust.iam.testsupport.TestSupport;

import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.net.URI;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Isolation des tenants (un tenant = un établissement) côté iam, sans serveur : le tenant vient seulement du paramètre
 * {@code tenant} de {@code /oauth/authorize}, puis du {@code tid} des jetons authentifiés. Réponse générique pour un
 * tenant absent, inconnu, suspendu ou mal formé ; un compte de A ne se connecte pas en déclarant B ; le même
 * identifiant existe dans deux tenants ; une révocation (jeton, famille) dans A est sans effet dans B ; un jeton de A
 * sur une ressource de B donne le 404 uniforme. La sécurité au niveau des lignes est vérifiée par les tests SQL et par
 * {@code PostgresRepositoriesTest} (groupe {@code postgres}).
 */
@Tag("SEC02")
@DisplayName("Multi-tenant (iam) : tenant choisi à la connexion, refus générique, jetons et révocations par tenant")
class TenantIsolationTest {

    private static final Pattern ACCESS = Pattern.compile("\"access_token\":\"([^\"]+)\"");
    private static final AtomicInteger IP = new AtomicInteger(1);

    private IamFixture f;
    private OAuthResource oauth;
    private UUID tenantA;
    private UUID tenantB;
    /** Même identifiant de connexion dans A et dans B, mots de passe et secrets TOTP différents. */
    private IamFixture.TestAccount aliceA;
    private IamFixture.TestAccount aliceB;
    /** Compte de A seulement. */
    private IamFixture.TestAccount bob;

    @BeforeEach
    void setUp() {
        f = new IamFixture();
        oauth = new OAuthResource(f.components, f.clock);
        tenantA = f.tenant;
        tenantB = f.newTenant("hopital-h2");
        aliceA = f.createAccount(tenantA, "clinicien-1", List.of(Roles.CLINICIEN));
        aliceB = f.createAccount(tenantB, "clinicien-1", List.of(Roles.CLINICIEN));
        bob = f.createAccount(tenantA, "radiologue-1", List.of(Roles.CLINICIEN));
    }

    private static String freshIp() {
        int n = IP.getAndIncrement();
        return "203.0." + ((n >> 8) & 0xff) + "." + (n & 0xff);
    }

    private static String verifier() {
        byte[] b = new byte[32];
        new SecureRandom().nextBytes(b);
        return Base64Url.encode(b);
    }

    /** {@code state} fixe : à {@code state} égal, tous les refus doivent donner la même redirection. */
    private static final String STATE = "etat-de-test-0123456789";

    /** {@code /oauth/authorize} ; {@code tenant} nul : paramètre absent. */
    private Response authorize(String tenant, String login, String password, String totp, String verifier) {
        MultivaluedMap<String, String> form = TestSupport.form("response_type", "code", "client_id",
                IamFixture.CLIENT_ID, "redirect_uri", IamFixture.REDIRECT, "state", STATE,
                "code_challenge", Pkce.challengeOf(verifier), "code_challenge_method", "S256", "tenant", tenant,
                "username", login, "password", password, "totp", totp);
        return oauth.authorize(form, TestSupport.connection(freshIp()));
    }

    private Response authorize(String tenant, IamFixture.TestAccount a, String verifier) {
        return authorize(tenant, a.login(), a.passwordText(), f.totpNow(a), verifier);
    }

    private static String code(Response r) {
        assertEquals(303, r.getStatus(), String.valueOf(r.getEntity()));
        Matcher m = Pattern.compile("(?:^|&)code=([^&]+)").matcher(URI.create(r.getHeaderString("Location"))
                .getRawQuery());
        assertTrue(m.find());
        return m.group(1);
    }

    /** Connexion complète dans le tenant du compte : réponse de {@code /oauth/token}. */
    private Response login(IamFixture.TestAccount a) {
        String v = verifier();
        Response token = oauth.token(TestSupport.form("grant_type", "authorization_code", "client_id",
                IamFixture.CLIENT_ID, "code", code(authorize(a.tenant().toString(), a, v)), "redirect_uri",
                IamFixture.REDIRECT, "code_verifier", v), TestSupport.headers());
        f.clock.advance(Duration.ofSeconds(30)); // pas TOTP suivant
        return token;
    }

    private static String accessToken(Response r) {
        assertEquals(200, r.getStatus(), String.valueOf(r.getEntity()));
        Matcher m = ACCESS.matcher((String) r.getEntity());
        assertTrue(m.find());
        return m.group(1);
    }

    private static String cookie(Response r, String name) {
        NewCookie c = r.getCookies().get(name);
        assertNotNull(c, name);
        return c.getValue();
    }

    private Response refresh(String refreshCookie) {
        return oauth.token(TestSupport.form("grant_type", "refresh_token", "client_id", IamFixture.CLIENT_ID),
                TestSupport.headers("Cookie", HttpSupport.REFRESH_COOKIE + "=" + refreshCookie, "Origin",
                        IamFixture.ORIGIN));
    }

    private AccessTokenClaims verify(String access) {
        return AccessTokenVerifier.ofTenants(IamFixture.ISSUER, IamFixture.API_AUDIENCE,
                pid -> f.keys.find(pid, f.clock.instant()),
                (tid, jti) -> f.revocations.isRevoked(UUID.fromString(tid), jti), f.clock).verify(access);
    }

    /** {@code GET} simulé vers api : authentification de core, puis ABAC sur le paramètre de chemin {@code etab}. */
    private int apiGet(String access, String fingerprint, String etabPath) {
        IamFixture.ApiRequest r = new IamFixture.ApiRequest(access, fingerprint);
        r.pathParameters.add("etab", etabPath);
        f.apiFilter().filter(r.context());
        if (r.aborted == null) {
            new AttributeAuthorizationFilter(resourceInfo(), () -> Optional.of(f.audit), f.clock).filter(r.context());
        }
        return r.whoamiStatus();
    }

    private static Map<String, List<Object>> headersOf(Response r) {
        Map<String, List<Object>> m = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        m.putAll(r.getHeaders());
        return m;
    }

    /** Ressource d'api type : liste des examens d'un établissement, réservée au tenant du jeton. */
    @Path("/etablissements/{etab}/examens")
    public static final class ExamensResource {
        @GET
        @RequireAttribute(name = "etab", source = RequireAttribute.Source.PATH_PARAM, param = "etab")
        public String list(@PathParam("etab") String etab) {
            return "[]";
        }
    }

    private static ResourceInfo resourceInfo() {
        Method method;
        try {
            method = ExamensResource.class.getMethod("list", String.class);
        } catch (NoSuchMethodException e) {
            throw new IllegalStateException(e);
        }
        return (ResourceInfo) Proxy.newProxyInstance(TenantIsolationTest.class.getClassLoader(),
                new Class<?>[] {ResourceInfo.class}, (p, m, a) -> switch (m.getName()) {
                    case "getResourceClass" -> ExamensResource.class;
                    case "getResourceMethod" -> method;
                    case "toString" -> "ExamensResourceInfo";
                    case "hashCode" -> System.identityHashCode(p);
                    case "equals" -> p == a[0];
                    default -> throw new UnsupportedOperationException(m.getName());
                });
    }

    @Test
    @DisplayName("Tenant absent, inconnu, suspendu, « default », plateforme ou mal formé : même refus générique qu'un "
            + "mauvais mot de passe (statut, corps, en-têtes), un Argon2id chacun, aucun code émis")
    void genericResponse() {
        UUID suspended = f.newTenant("hopital-suspendu");
        IamFixture.TestAccount carol = f.createAccount(suspended, "clinicien-2", List.of(Roles.CLINICIEN));
        f.store.suspendTenant(suspended);

        long before = f.hasher.computations();
        Response reference = authorize(tenantA.toString(), aliceA.login(), f.randomPasswordText(), "000000",
                verifier());
        assertEquals(before + 1, f.hasher.computations());
        assertEquals("access_denied", TestSupport.authorizeError(reference));

        Map<String, Response> cases = new LinkedHashMap<>();
        cases.put("tenant absent", authorize(null, aliceA, verifier()));
        cases.put("tenant inconnu", authorize(UUID.randomUUID().toString(), aliceA, verifier()));
        cases.put("tenant suspendu (identifiants justes)", authorize(suspended.toString(), carol, verifier()));
        cases.put("« default » de la phase 2", authorize(Tenant.DEFAULT, aliceA, verifier()));
        cases.put("tenant plateforme", authorize(TenantIds.PLATFORM.toString(), aliceA, verifier()));
        cases.put("tenant en majuscules", authorize(tenantA.toString().toUpperCase(Locale.ROOT), aliceA, verifier()));
        cases.put("tenant vide", authorize("", aliceA, verifier()));
        cases.put("tenant entre accolades", authorize("{" + tenantA + "}", aliceA, verifier()));
        int codes = f.store.authCodeCount();
        long computed = before + 1;
        for (Map.Entry<String, Response> e : cases.entrySet()) {
            Response r = e.getValue();
            assertEquals(reference.getStatus(), r.getStatus(), e.getKey());
            assertEquals(reference.getEntity(), r.getEntity(), e.getKey());
            assertEquals(headersOf(reference).toString(), headersOf(r).toString(), e.getKey());
            computed++;
        }
        assertEquals(computed, f.hasher.computations(), "un Argon2id par essai (entrée factice) : aucune différence "
                + "de temps entre tenant refusé et mauvais mot de passe");
        assertEquals(0, codes, "aucun code émis");
        assertTrue(f.audit.events.stream().noneMatch(e -> e.type() == AuditEventType.LOGIN_SUCCESS));
        List<AuditEvent> refused = f.audit.events.subList(1, f.audit.events.size());
        assertTrue(refused.stream().allMatch(e -> TenantIds.PLATFORM.equals(e.tenant())),
                "tenant refusé : échecs dans la chaîne de la plateforme");
        assertEquals(tenantA, f.audit.events.getFirst().tenant(), "mauvais mot de passe : chaîne du tenant A");
    }

    @Test
    @DisplayName("Un compte du tenant A ne se connecte pas en déclarant le tenant B (même si B a le même identifiant)")
    void crossTenantLoginRefused() {
        Response reference = authorize(tenantB.toString(), aliceB.login(), f.randomPasswordText(), "000000",
                verifier());
        Response aliceAsB = authorize(tenantB.toString(), aliceA, verifier());
        Response bobAsB = authorize(tenantB.toString(), bob, verifier());
        for (Response r : List.of(aliceAsB, bobAsB)) {
            assertEquals(reference.getStatus(), r.getStatus());
            assertEquals(reference.getEntity(), r.getEntity());
            assertEquals(headersOf(reference).toString(), headersOf(r).toString());
        }
        assertEquals(0, f.store.authCodeCount(), "aucun code émis");
        // Les identifiants de A, déclarés dans A, sont acceptés : le refus tenait au tenant déclaré.
        assertEquals(tenantA.toString(), verify(accessToken(login(bob))).tid());
    }

    @Test
    @DisplayName("Même identifiant dans deux tenants : deux comptes distincts, chacun reçoit un jeton portant son tid")
    void sameLoginTwoTenants() {
        assertEquals(aliceA.login(), aliceB.login());
        AccessTokenClaims a = verify(accessToken(login(aliceA)));
        AccessTokenClaims b = verify(accessToken(login(aliceB)));
        assertEquals(tenantA.toString(), a.tid());
        assertEquals(tenantB.toString(), b.tid());
        assertEquals(aliceA.id().toString(), a.sub());
        assertEquals(aliceB.id().toString(), b.sub());
        assertNotEquals(a.sub(), b.sub());
    }

    @Test
    @DisplayName("Jeton du tenant A sur une ressource du tenant B : 404 uniforme ; sur A : accès")
    void crossTenantResource404() {
        Response t = login(aliceA);
        String access = accessToken(t);
        String fingerprint = cookie(t, FingerprintCookie.NAME);
        assertEquals(200, apiGet(access, fingerprint, tenantA.toString()));
        assertEquals(404, apiGet(access, fingerprint, tenantB.toString()));
        assertEquals(404, apiGet(access, fingerprint, UUID.randomUUID().toString()), "même refus qu'un tenant absent");
        assertEquals(404, apiGet(access, fingerprint, tenantA.toString().toUpperCase(Locale.ROOT)));
    }

    @Test
    @DisplayName("Révocation dans A (déconnexion, rejeu de famille) : sans effet sur les jetons de B")
    void revocationScopedToTenant() {
        Response ta = login(aliceA);
        Response tb = login(aliceB);
        String accessA = accessToken(ta);
        String accessB = accessToken(tb);
        String fA = cookie(ta, FingerprintCookie.NAME);
        String fB = cookie(tb, FingerprintCookie.NAME);
        String refreshB = cookie(tb, HttpSupport.REFRESH_COOKIE);

        // Déconnexion dans A : jeton de A refusé, jeton de B accepté ; jti inscrit dans A seulement.
        Response out = new LogoutResource(f.components).logout(TestSupport.headers("Authorization",
                "Bearer " + accessA, "Origin", IamFixture.ORIGIN));
        assertEquals(200, out.getStatus());
        assertEquals(401, apiGet(accessA, fA, tenantA.toString()));
        assertEquals(200, apiGet(accessB, fB, tenantB.toString()));
        AccessTokenClaims a = AccessTokenClaims.parse(payload(accessA));
        assertTrue(f.revocations.isRevoked(tenantA, a.jti()));
        assertTrue(f.revocations.isRevoked(tenantA, a.fam()), "famille de A révoquée");
        assertFalse(f.revocations.isRevoked(tenantB, a.jti()), "le même jti n'est pas révoqué dans B");
        assertFalse(f.revocations.isRevoked(tenantB, a.fam()));

        // Rejeu d'un jeton de rafraîchissement dans A (nouvelle connexion) : famille de A révoquée, pas celle de B.
        String refreshA = cookie(login(aliceA), HttpSupport.REFRESH_COOKIE);
        assertEquals(200, refresh(refreshA).getStatus());
        assertEquals(400, refresh(refreshA).getStatus(), "rejeu");
        assertTrue(f.revocations.revoked.keySet().stream().allMatch(k -> k.startsWith(tenantA + "/")),
                "révocations inscrites dans le tenant A seulement");
        assertEquals(200, refresh(refreshB).getStatus(), "famille de B intacte");
        assertEquals(200, apiGet(accessB, fB, tenantB.toString()));
        assertFalse(f.revocations.isRevoked(tenantB, a.jti()), "le même jti n'est pas révoqué dans B");
    }

    @Test
    @DisplayName("Tenant suspendu après la connexion : rafraîchissement refusé (même refus qu'un jeton inconnu)")
    void suspendedTenantStopsRefresh() {
        Response tb = login(aliceB);
        String refreshB = cookie(tb, HttpSupport.REFRESH_COOKIE);
        Response garbage = refresh("v4.local.inconnu");
        f.store.suspendTenant(tenantB);
        Response r = refresh(refreshB);
        assertEquals(garbage.getStatus(), r.getStatus());
        assertEquals(garbage.getEntity(), r.getEntity());
        Response ta = login(aliceA);
        assertEquals(200, refresh(cookie(ta, HttpSupport.REFRESH_COOKIE)).getStatus(), "tenant A non concerné");
    }

    /** Corps signé d'un jeton {@code v4.public} (message JSON suivi de la signature de 64 octets). */
    private static byte[] payload(String token) {
        String[] parts = token.split("\\.");
        byte[] raw = Base64Url.decode(parts[2]);
        return java.util.Arrays.copyOf(raw, raw.length - 64);
    }
}
