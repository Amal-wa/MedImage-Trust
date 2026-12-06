package tn.medimagetrust.common.security;

import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.error.Problems;
import tn.medimagetrust.common.testsupport.FakeRequest;
import tn.medimagetrust.common.testsupport.FakeResourceInfo;
import tn.medimagetrust.common.testsupport.RecordingAuditSink;
import tn.medimagetrust.common.testsupport.TestTokens;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Tag("SEC03")
@DisplayName("ABAC (établissement, second facteur) et ré-authentification")
class AuthorizationFiltersTest {

    /** Établissement du jeton de test : son tenant ({@code tid}). */
    private static final String H1 = TestTokens.TENANT;
    /** Un autre tenant. */
    private static final String H2 = "0b7e5c2d-1a3f-4e6b-8c9d-2f4a6b8c0d1e";

    private final RecordingAuditSink audit = new RecordingAuditSink();
    private final Clock clock = Clock.fixed(TestTokens.NOW, ZoneOffset.UTC);

    private static FakeRequest authenticated(String etab, List<String> amr, Instant authTime) {
        FakeRequest r = new FakeRequest();
        r.securityContext = new TokenSecurityContext(
                new MedImagePrincipal("u-7f3a9c", TestTokens.TENANT_ID, Set.of(Roles.CLINICIEN), etab, authTime, amr, "jti-1"), true);
        return r;
    }

    private void abac(String method, FakeRequest r) {
        new AttributeAuthorizationFilter(new FakeResourceInfo(SampleResource.class, method),
                () -> Optional.of(audit), clock).filter(r.context());
    }

    private void reauth(String method, FakeRequest r) {
        new RecentAuthenticationFilter(new FakeResourceInfo(SampleResource.class, method),
                () -> Optional.of(audit), clock).filter(r.context());
    }

    private static void assertProblem(Response resp, int status) {
        assertNotNull(resp);
        assertEquals(status, resp.getStatus());
        assertEquals("application/problem+json", resp.getMediaType().toString());
        assertEquals("no-store", resp.getHeaderString(HttpHeaders.CACHE_CONTROL));
        assertTrue(((String) resp.getEntity()).contains("\"title\":\"" + Problems.title(status) + "\""));
    }

    @Test
    @DisplayName("Bon établissement : accepté")
    void sameEtab() {
        FakeRequest r = authenticated("H1", List.of("pwd"), TestTokens.NOW).pathParam("etab", H1);
        abac("list", r);
        assertNull(r.aborted);
        assertTrue(audit.events().isEmpty());
    }

    @Test
    @DisplayName("Autre établissement : 404 uniforme (comme une ressource inexistante), ACCESS_DENIED audité")
    void otherEtab() {
        FakeRequest r = authenticated("H1", List.of("pwd", "otp"), TestTokens.NOW).pathParam("etab", H2);
        abac("list", r);
        assertProblem(r.aborted, 404);
        assertEquals(Problems.response(404).getEntity(), r.aborted.getEntity(), "corps identique à un 404 ordinaire");
        assertEquals(AuditEventType.ACCESS_DENIED, audit.events().getLast().type());
        assertEquals("etab_mismatch", audit.events().getLast().reason());
        assertEquals("u-7f3a9c", audit.events().getLast().actor());
    }

    @Test
    @DisplayName("Jeton sans établissement : 404 (seul le tid compte ; ancien code d'établissement au chemin : 404)")
    void noEtabInToken() {
        FakeRequest r = authenticated(null, List.of("pwd"), TestTokens.NOW).pathParam("etab", "H1");
        abac("list", r);
        assertProblem(r.aborted, 404);
    }

    @Test
    @DisplayName("amr sans otp : 403 ; avec otp : accepté")
    void secondFactor() {
        FakeRequest pwd = authenticated("H1", List.of("pwd"), TestTokens.NOW).pathParam("etab", H1);
        abac("otpOnly", pwd);
        assertProblem(pwd.aborted, 403);
        assertEquals("amr_missing", audit.events().getLast().reason());

        FakeRequest otp = authenticated("H1", List.of("pwd", "otp"), TestTokens.NOW).pathParam("etab", H1);
        abac("otpOnly", otp);
        assertNull(otp.aborted);
    }

    @Test
    @DisplayName("Autre établissement et pas d'otp : 404 d'abord (ne révèle pas l'existence de la ressource)")
    void resourceBeforeIdentity() {
        FakeRequest r = authenticated("H1", List.of("pwd"), TestTokens.NOW).pathParam("etab", H2);
        abac("extract", r);
        assertProblem(r.aborted, 404);
    }

    @Test
    @DisplayName("Règle ABAC sans principal : 401")
    void abacWithoutPrincipal() {
        FakeRequest r = new FakeRequest().pathParam("etab", H1);
        abac("list", r);
        assertProblem(r.aborted, 401);
    }

    @Test
    @DisplayName("Méthode sans règle : rien n'est contrôlé")
    void noRule() {
        FakeRequest r = new FakeRequest();
        abac("free", r);
        reauth("free", r);
        assertNull(r.aborted);
    }

    @Test
    @DisplayName("Authentification d'il y a 4 min : acceptée ; exactement 5 min : acceptée")
    void recentEnough() {
        FakeRequest r = authenticated("H1", List.of("pwd", "otp"), TestTokens.NOW.minus(Duration.ofMinutes(4)));
        reauth("sensitive", r);
        assertNull(r.aborted);
        FakeRequest limit = authenticated("H1", List.of("pwd", "otp"), TestTokens.NOW.minus(Duration.ofMinutes(5)));
        reauth("sensitive", limit);
        assertNull(limit.aborted);
    }

    @Test
    @DisplayName("Authentification d'il y a 6 min : 401, insufficient_user_authentication, max_age=300 (RFC 9470)")
    void tooOld() {
        FakeRequest r = authenticated("H1", List.of("pwd", "otp"), TestTokens.NOW.minus(Duration.ofMinutes(6)));
        reauth("sensitive", r);
        assertProblem(r.aborted, 401);
        assertEquals("Bearer error=\"insufficient_user_authentication\", max_age=300",
                r.aborted.getHeaderString(HttpHeaders.WWW_AUTHENTICATE));
        assertTrue(((String) r.aborted.getEntity()).contains(Problems.REAUTHENTICATION_REQUIRED));
        assertEquals(AuditEventType.REAUTH_REQUIRED, audit.events().getLast().type());
    }

    @Test
    @DisplayName("auth_time absent ou dans le futur : 401")
    void authTimeMissingOrFuture() {
        FakeRequest none = authenticated("H1", List.of("pwd"), null);
        reauth("sensitive", none);
        assertProblem(none.aborted, 401);
        FakeRequest future = authenticated("H1", List.of("pwd"), TestTokens.NOW.plus(Duration.ofMinutes(10)));
        reauth("sensitive", future);
        assertProblem(future.aborted, 401);
    }

    @Test
    @DisplayName("Annotations bien formées : le démarrage passe")
    void wellFormedAtStartup() {
        SecurityAnnotationsFeature feature = new SecurityAnnotationsFeature();
        for (String m : List.of("list", "extract", "otpOnly", "sensitive", "free")) {
            assertDoesNotThrow(() -> feature.configure(new FakeResourceInfo(SampleResource.class, m), null));
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"etabConstant", "etabUnknownParam", "amrEmpty", "unknownAttribute", "amrFromPath",
            "zeroAge"})
    @DisplayName("Annotation mal formée : le démarrage échoue (pas la requête)")
    void malformedFailsAtStartup(String method) {
        IllegalStateException e = assertThrows(IllegalStateException.class, () -> new SecurityAnnotationsFeature()
                .configure(new FakeResourceInfo(MalformedResource.class, method), null));
        assertTrue(e.getMessage().contains(method));
    }

    @Test
    @DisplayName("Annotation mal formée atteinte quand même à l'exécution : refus 403, jamais d'accès")
    void malformedAtRuntimeDenied() {
        FakeRequest r = authenticated("H1", List.of("pwd", "otp"), TestTokens.NOW).pathParam("etab", H1);
        new AttributeAuthorizationFilter(new FakeResourceInfo(MalformedResource.class, "unknownAttribute"),
                () -> Optional.of(audit), clock).filter(r.context());
        assertProblem(r.aborted, 403);
    }

    @Test
    @DisplayName("Isolation : jeton du tenant A, chemin du tenant B → 404, même si la revendication etab vaut B")
    void tenantMismatch() {
        FakeRequest r = authenticated(H2, List.of("pwd", "otp"), TestTokens.NOW).pathParam("etab", H2);
        abac("list", r);
        assertProblem(r.aborted, 404);
        assertEquals(Problems.response(404).getEntity(), r.aborted.getEntity());
        assertEquals("etab_mismatch", audit.events().getLast().reason());
        assertEquals(TestTokens.TENANT_ID, audit.events().getLast().tenant(), "refus audité dans le tenant du jeton");
        FakeRequest upper = authenticated(H1, List.of("pwd"), TestTokens.NOW).pathParam("etab", H1.toUpperCase());
        abac("list", upper);
        assertProblem(upper.aborted, 404);
    }
}
