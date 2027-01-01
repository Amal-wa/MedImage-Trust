package tn.medimagetrust.common.security;

import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.error.Problem;
import tn.medimagetrust.common.testsupport.FakeRequest;
import tn.medimagetrust.common.testsupport.InMemoryRevocationList;
import tn.medimagetrust.common.testsupport.RecordingAuditSink;
import tn.medimagetrust.common.testsupport.TestTokens;
import tn.medimagetrust.common.token.Base64Url;
import tn.medimagetrust.common.token.PasetoV4Public;

import java.time.Clock;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Tag("SEC02")
@DisplayName("Filtre d'authentification : jeton, empreinte anti-vol, révocation, échec fermé")
class AuthenticationFilterTest {

    private final TestTokens tokens = new TestTokens();
    private final InMemoryRevocationList revocations = new InMemoryRevocationList();
    private final RecordingAuditSink audit = new RecordingAuditSink();
    private final Clock clock = Clock.fixed(TestTokens.NOW, ZoneOffset.UTC);
    private final FingerprintCookie.Fingerprint fingerprint = FingerprintCookie.generate();
    private final SecurityConfiguration config =
            SecurityConfiguration.of(TestTokens.ISSUER, TestTokens.AUDIENCE, tokens::lookup);

    private AuthenticationFilter filter() {
        return new AuthenticationFilter(config, () -> Optional.of(revocations), () -> Optional.of(audit), clock);
    }

    private String validToken() {
        TestTokens.Claims c = TestTokens.claims();
        c.fph = fingerprint.hash();
        c.roles = List.of(Roles.CLINICIEN, Roles.SPECIALISTE, "super_admin_inconnu");
        return tokens.sign(c);
    }

    private FakeRequest request(String token) {
        return new FakeRequest().header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                .cookie(FingerprintCookie.NAME, fingerprint.cookieValue());
    }

    /** Refus attendu : 401 générique, WWW-Authenticate invalid_token, audit AUTH_TOKEN_REJECTED sans le jeton. */
    private void assertRejected(FakeRequest r, String token, String reason) {
        Response resp = r.aborted;
        assertNotNull(resp, "requête refusée");
        assertEquals(401, resp.getStatus());
        assertEquals(AuthenticationFilter.INVALID_TOKEN, resp.getHeaderString(HttpHeaders.WWW_AUTHENTICATE));
        assertEquals(Problem.MEDIA_TYPE, resp.getMediaType().toString());
        assertEquals("no-store", resp.getHeaderString(HttpHeaders.CACHE_CONTROL));
        String body = (String) resp.getEntity();
        assertTrue(body.contains("\"title\":\"Authentification requise\""), body);
        if (token != null) {
            assertFalse(body.contains(token));
        }
        assertSame(FakeRequest.ANONYMOUS, r.securityContext, "aucun principal installé");
        AuditEvent last = audit.events().getLast();
        assertEquals(AuditEventType.AUTH_TOKEN_REJECTED, last.type());
        assertEquals(AuditOutcome.FAILURE, last.outcome());
        assertEquals(AuditEvent.ANONYMOUS, last.actor());
        assertEquals(reason, last.reason());
        if (token != null) {
            assertFalse(last.toString().contains(token), "le jeton n'est jamais audité");
        }
    }

    @Test
    @DisplayName("Jeton valide et cookie d'empreinte : principal installé, rôles lus dans le jeton, rôles inconnus écartés")
    void valid() {
        FakeRequest r = request(validToken());
        filter().filter(r.context());
        assertNull(r.aborted);
        MedImagePrincipal p = assertInstanceOf(MedImagePrincipal.class, r.securityContext.getUserPrincipal());
        assertEquals("u-7f3a9c", p.getName());
        assertEquals("H1", p.etab());
        assertEquals("jti-0001", p.jti());
        assertTrue(r.securityContext.isUserInRole(Roles.CLINICIEN));
        assertTrue(r.securityContext.isUserInRole(Roles.SPECIALISTE));
        assertFalse(r.securityContext.isUserInRole("super_admin_inconnu"));
        assertFalse(r.securityContext.isUserInRole(Roles.ADMINISTRATEUR));
        assertTrue(r.securityContext.isSecure());
        assertEquals("Bearer", r.securityContext.getAuthenticationScheme());
        assertTrue(audit.events().isEmpty());
    }

    @Test
    @DisplayName("Sans en-tête Authorization : la requête passe avec un contexte anonyme (@PermitAll accessible)")
    void absent() {
        FakeRequest r = new FakeRequest();
        filter().filter(r.context());
        assertNull(r.aborted);
        assertNull(r.securityContext.getUserPrincipal(), "aucun principal");
        for (String role : new String[] {Roles.CLINICIEN, Roles.SPECIALISTE, Roles.ADMINISTRATEUR}) {
            assertFalse(r.securityContext.isUserInRole(role), role);
        }
        assertNull(r.securityContext.getAuthenticationScheme());
        assertTrue(r.securityContext.isSecure(), "HTTPS du conteneur conservé");
        assertTrue(audit.events().isEmpty());
    }

    @Test
    @DisplayName("Jeton falsifié (un octet du message) : 401")
    void tampered() {
        String t = validToken();
        String[] parts = t.substring(PasetoV4Public.HEADER.length()).split("\\.");
        byte[] body = Base64Url.decode(parts[0]);
        body[3] ^= 0x01;
        String forged = PasetoV4Public.HEADER + Base64Url.encode(body) + "." + parts[1];
        FakeRequest r = request(forged);
        filter().filter(r.context());
        assertRejected(r, forged, "invalid_token");
    }

    @Test
    @DisplayName("kid inconnu : 401")
    void unknownKid() {
        TestTokens other = new TestTokens();
        TestTokens.Claims c = TestTokens.claims();
        c.fph = fingerprint.hash();
        String t = other.sign(c);
        FakeRequest r = request(t);
        filter().filter(r.context());
        assertRejected(r, t, "invalid_token");
    }

    @Test
    @DisplayName("Cookie d'empreinte absent : 401")
    void fingerprintMissing() {
        String t = validToken();
        FakeRequest r = new FakeRequest().header(HttpHeaders.AUTHORIZATION, "Bearer " + t);
        filter().filter(r.context());
        assertRejected(r, t, "fingerprint_mismatch");
    }

    @Test
    @DisplayName("Cookie d'empreinte faux (jeton volé rejoué avec un autre cookie) : 401")
    void fingerprintWrong() {
        String t = validToken();
        FakeRequest r = new FakeRequest().header(HttpHeaders.AUTHORIZATION, "Bearer " + t)
                .cookie(FingerprintCookie.NAME, FingerprintCookie.generate().cookieValue());
        filter().filter(r.context());
        assertRejected(r, t, "fingerprint_mismatch");
    }

    @Test
    @DisplayName("Jeton sans fph : 401 même avec un cookie")
    void noFphClaim() {
        String t = tokens.sign(TestTokens.claims());
        FakeRequest r = request(t);
        filter().filter(r.context());
        assertRejected(r, t, "fingerprint_mismatch");
    }

    @Test
    @DisplayName("Jeton révoqué : 401")
    void revoked() {
        String t = validToken();
        revocations.revoke("jti-0001", TestTokens.NOW.plusSeconds(300));
        FakeRequest r = request(t);
        filter().filter(r.context());
        assertRejected(r, t, "invalid_token");
    }

    @Test
    @DisplayName("Aucune liste de révocation disponible : toute requête authentifiée est refusée (échec fermé)")
    void noRevocationList() {
        String t = validToken();
        FakeRequest r = request(t);
        new AuthenticationFilter(config, Optional::empty, () -> Optional.of(audit), clock).filter(r.context());
        assertRejected(r, t, "revocation_unavailable");
        FakeRequest anonymous = new FakeRequest();
        new AuthenticationFilter(config, Optional::empty, () -> Optional.of(audit), clock).filter(anonymous.context());
        assertNull(anonymous.aborted, "un point d'accès @PermitAll reste accessible sans jeton");
    }

    @Test
    @DisplayName("Aucun journal d'audit disponible : refus (journal obligatoire)")
    void noAuditSink() {
        FakeRequest r = request(validToken());
        new AuthenticationFilter(config, () -> Optional.of(revocations), Optional::empty, clock).filter(r.context());
        assertNotNull(r.aborted);
        assertEquals(401, r.aborted.getStatus());
        assertSame(FakeRequest.ANONYMOUS, r.securityContext);
    }

    @Test
    @DisplayName("Journal d'audit en panne : refus")
    void failingAuditSink() {
        AuditSink broken = e -> {
            throw new IllegalStateException("disque plein");
        };
        String t = validToken();
        String[] parts = t.split("\\.");
        FakeRequest r = request(parts[0] + "." + parts[1] + ".x" + parts[2] + "." + parts[3]);
        new AuthenticationFilter(config, () -> Optional.of(revocations), () -> Optional.of(broken), clock)
                .filter(r.context());
        assertEquals(401, r.aborted.getStatus());
    }

    @Test
    @DisplayName("Configuration absente (issuer, audience ou URL des clés) : refus")
    void missingConfiguration() {
        FakeRequest r = request(validToken());
        new AuthenticationFilter(SecurityConfiguration.missing(), () -> Optional.of(revocations),
                () -> Optional.of(audit), clock).filter(r.context());
        assertRejected(r, null, "configuration_missing");
    }

    @Test
    @DisplayName("Deux en-têtes Authorization, deux jetons, schéma Basic, jeton de plus de 4 Kio, v4.local : 401")
    void malformedHeaders() {
        String t = validToken();
        FakeRequest two = request(t).header(HttpHeaders.AUTHORIZATION, "Bearer " + t);
        filter().filter(two.context());
        assertRejected(two, t, "malformed_header");

        FakeRequest comma = new FakeRequest().header(HttpHeaders.AUTHORIZATION, "Bearer " + t + ", Bearer " + t)
                .cookie(FingerprintCookie.NAME, fingerprint.cookieValue());
        filter().filter(comma.context());
        assertRejected(comma, t, "malformed_header");

        FakeRequest basic = new FakeRequest().header(HttpHeaders.AUTHORIZATION, "Basic dXNlcjpwYXNz");
        filter().filter(basic.context());
        assertRejected(basic, null, "malformed_header");

        String huge = PasetoV4Public.HEADER + "A".repeat(4097);
        FakeRequest big = request(huge);
        filter().filter(big.context());
        assertRejected(big, null, "malformed_header");

        String local = "v4.local." + t.substring(PasetoV4Public.HEADER.length());
        FakeRequest alg = request(local);
        filter().filter(alg.context());
        assertRejected(alg, local, "invalid_token");
    }

    @Test
    @DisplayName("Schéma insensible à la casse : « bearer » accepté")
    void caseInsensitiveScheme() {
        FakeRequest r = new FakeRequest().header(HttpHeaders.AUTHORIZATION, "bearer " + validToken())
                .cookie(FingerprintCookie.NAME, fingerprint.cookieValue());
        filter().filter(r.context());
        assertNull(r.aborted);
    }
}
