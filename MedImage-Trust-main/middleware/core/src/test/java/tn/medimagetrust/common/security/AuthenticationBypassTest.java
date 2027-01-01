package tn.medimagetrust.common.security;

import jakarta.ws.rs.ForbiddenException;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.SecurityContext;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tn.medimagetrust.common.error.WebApplicationExceptionMapper;
import tn.medimagetrust.common.testsupport.FakeRequest;
import tn.medimagetrust.common.testsupport.InMemoryRevocationList;
import tn.medimagetrust.common.testsupport.RecordingAuditSink;
import tn.medimagetrust.common.testsupport.TestTokens;

import java.lang.reflect.Field;
import java.security.Principal;
import java.time.Clock;
import java.time.ZoneOffset;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tentatives de contournement de l'authentification (revue de cohérence, ligne 19 ; alerte CodeQL
 * java/user-controlled-bypass). Chaque tentative doit donner 401 : soit le filtre refuse lui-même, soit il installe un
 * contexte anonyme et une méthode {@code @RolesAllowed} est refusée en 401 (filtre de rôles puis
 * {@link WebApplicationExceptionMapper}). Le filtre ne lit jamais le chemin : aucune forme de chemin ne change sa
 * décision.
 */
@Tag("SEC02")
@DisplayName("Contournement de l'authentification : chemins truqués, cookies, en-têtes choisis par le client → 401")
class AuthenticationBypassTest {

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
        c.roles = List.of(Roles.CLINICIEN);
        return tokens.sign(c);
    }

    /**
     * Statut final d'une méthode {@code @RolesAllowed(clinicien)} : refus du filtre, ou décision du filtre de rôles sur
     * le contexte installé (403 converti en 401 sans principal par le mapper de core), ou 200.
     */
    private static int statusOfRoleProtectedMethod(FakeRequest r) throws ReflectiveOperationException {
        if (r.aborted != null) {
            return r.aborted.getStatus();
        }
        if (r.securityContext.isUserInRole(Roles.CLINICIEN)) {
            return 200;
        }
        WebApplicationExceptionMapper mapper = new WebApplicationExceptionMapper();
        Field field = WebApplicationExceptionMapper.class.getDeclaredField("securityContext");
        field.setAccessible(true);
        field.set(mapper, r.securityContext);
        return mapper.toResponse(new ForbiddenException("Access forbidden: role not allowed")).getStatus();
    }

    private int run(FakeRequest r) throws ReflectiveOperationException {
        filter().filter(r.context());
        assertTrue(r.uriInfoCalls.isEmpty(), "le filtre a lu l'URI : " + r.uriInfoCalls);
        return statusOfRoleProtectedMethod(r);
    }

    @ParameterizedTest(name = "chemin {0}")
    @ValueSource(strings = {"/api/health/../whoami", "/api/health/%2e%2e/whoami", "/api/%2E%2E/api/whoami",
        "/api/health%2Fwhoami", "/api/health%2fwhoami", "//api//whoami", "/API/HEALTH", "/api/Health",
        "/api/health;x=1", "/api/health;/../whoami", "/api/health..;/whoami", "/api/./health", "/api/health/",
        "/api/health%00", "/api/health%20", "/api/%68ealth"})
    @DisplayName("Chemin truqué : sans jeton, jeton invalide ou jeton sans cookie → 401 ; le chemin n'est jamais lu")
    void forgedPathsGive401(String path) throws ReflectiveOperationException {
        assertEquals(401, run(new FakeRequest().path(path)), "sans jeton");
        assertEquals(401, run(new FakeRequest().path(path)
                .header(HttpHeaders.AUTHORIZATION, "Bearer v4.public.AAAA")), "jeton invalide");
        assertEquals(401, run(new FakeRequest().path(path)
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + validToken())), "jeton sans cookie");
    }

    @Test
    @DisplayName("Contrôle positif : jeton valide et cookie unique parmi d'autres cookies → 200")
    void validTokenWithSingleCookieAmongOthersPasses() throws ReflectiveOperationException {
        FakeRequest r = new FakeRequest().header(HttpHeaders.AUTHORIZATION, "Bearer " + validToken())
                .header(HttpHeaders.COOKIE, "theme=sombre; " + FingerprintCookie.NAME + "=" + fingerprint.cookieValue()
                        + "; langue=fr");
        assertEquals(200, run(r));
        assertInstanceOf(MedImagePrincipal.class, r.securityContext.getUserPrincipal());
    }

    @Test
    @DisplayName("Contexte du conteneur déjà authentifié, sans jeton : remplacé par un contexte anonyme → 401")
    void containerIdentityIsNeverTrusted() throws ReflectiveOperationException {
        FakeRequest r = new FakeRequest();
        Principal admin = () -> "admin-du-conteneur";
        r.securityContext = new SecurityContext() {
            @Override
            public Principal getUserPrincipal() {
                return admin;
            }

            @Override
            public boolean isUserInRole(String role) {
                return true;
            }

            @Override
            public boolean isSecure() {
                return true;
            }

            @Override
            public String getAuthenticationScheme() {
                return "BASIC";
            }
        };
        assertEquals(401, run(r));
        assertNull(r.securityContext.getUserPrincipal());
    }

    @ParameterizedTest(name = "cookie {0}")
    @ValueSource(strings = {"ABSENT", "", "MODIFIE", "NOM_EN_MINUSCULES", "DOUBLE_BON_PUIS_FAUX", "DOUBLE_FAUX_PUIS_BON",
        "DOUBLE_IDENTIQUE", "DEUX_EN_TETES", "VIRGULE", "GUILLEMETS", "ESPACE_INTERNE", "CONTENEUR_GARDE_LE_BON"})
    @DisplayName("Cookie d'empreinte absent, vide, modifié, en double ou mal formé, avec un jeton valide → 401")
    void badFingerprintCookiesGive401(String kind) throws ReflectiveOperationException {
        String good = fingerprint.cookieValue();
        String bad = (good.charAt(0) == 'A' ? 'B' : 'A') + good.substring(1);
        String name = FingerprintCookie.NAME;
        FakeRequest r = new FakeRequest().header(HttpHeaders.AUTHORIZATION, "Bearer " + validToken());
        switch (kind) {
            case "ABSENT" -> { }
            case "" -> r.header(HttpHeaders.COOKIE, name + "=");
            case "MODIFIE" -> r.header(HttpHeaders.COOKIE, name + "=" + bad);
            case "NOM_EN_MINUSCULES" -> r.header(HttpHeaders.COOKIE, name.toLowerCase() + "=" + good);
            case "DOUBLE_BON_PUIS_FAUX" -> r.header(HttpHeaders.COOKIE, name + "=" + good + "; " + name + "=" + bad);
            case "DOUBLE_FAUX_PUIS_BON" -> r.header(HttpHeaders.COOKIE, name + "=" + bad + "; " + name + "=" + good);
            case "DOUBLE_IDENTIQUE" -> r.header(HttpHeaders.COOKIE, name + "=" + good + "; " + name + "=" + good);
            case "DEUX_EN_TETES" -> r.header(HttpHeaders.COOKIE, name + "=" + good).header(HttpHeaders.COOKIE,
                    name + "=" + good);
            case "VIRGULE" -> r.header(HttpHeaders.COOKIE, name + "=" + good + ", " + name + "=" + bad);
            case "GUILLEMETS" -> r.header(HttpHeaders.COOKIE, name + "=\"" + good + "\"");
            case "ESPACE_INTERNE" -> r.header(HttpHeaders.COOKIE, name + "=" + good.substring(0, 5) + " "
                    + good.substring(5));
            // Le conteneur a retenu la bonne valeur (Map de getCookies), mais le client en a envoyé deux : ambigu, refus.
            case "CONTENEUR_GARDE_LE_BON" -> r.cookie(name, good).header(HttpHeaders.COOKIE, name + "=" + bad);
            default -> throw new IllegalArgumentException(kind);
        }
        assertEquals(401, run(r), kind);
        assertNotNull(r.aborted, "refusé par le filtre lui-même");
    }

    @ParameterizedTest(name = "Authorization {0}")
    @ValueSource(strings = {"DEUX_VALIDES", "VALIDE_PUIS_INVALIDE", "VIDE", "SCHEMA_SEUL", "DEUX_ESPACES",
        "VIRGULE", "BASIC", "TABULATION", "NOM_EN_MINUSCULES_INVALIDE", "NOM_EN_MAJUSCULES_VIDE"})
    @DisplayName("En-tête Authorization dupliqué, vide ou mal formé (y compris sous un nom en autre casse) → 401")
    void badAuthorizationHeadersGive401(String kind) throws ReflectiveOperationException {
        String token = validToken();
        FakeRequest r = new FakeRequest().cookie(FingerprintCookie.NAME, fingerprint.cookieValue());
        switch (kind) {
            case "DEUX_VALIDES" -> r.header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                    .header(HttpHeaders.AUTHORIZATION, "Bearer " + token);
            case "VALIDE_PUIS_INVALIDE" -> r.header(HttpHeaders.AUTHORIZATION, "Bearer " + token)
                    .header(HttpHeaders.AUTHORIZATION, "Bearer v4.public.AAAA");
            case "VIDE" -> r.header(HttpHeaders.AUTHORIZATION, "");
            case "SCHEMA_SEUL" -> r.header(HttpHeaders.AUTHORIZATION, "Bearer");
            case "DEUX_ESPACES" -> r.header(HttpHeaders.AUTHORIZATION, "Bearer  " + token);
            case "VIRGULE" -> r.header(HttpHeaders.AUTHORIZATION, "Bearer " + token + ", Bearer " + token);
            case "BASIC" -> r.header(HttpHeaders.AUTHORIZATION, "Basic YWRtaW46YWRtaW4=");
            case "TABULATION" -> r.header(HttpHeaders.AUTHORIZATION, "Bearer\t" + token);
            case "NOM_EN_MINUSCULES_INVALIDE" -> r.header("authorization", "Bearer v4.public.AAAA");
            case "NOM_EN_MAJUSCULES_VIDE" -> r.header("AUTHORIZATION", "");
            default -> throw new IllegalArgumentException(kind);
        }
        assertEquals(401, run(r), kind);
        assertNotNull(r.aborted, "refusé par le filtre lui-même, jamais traité comme anonyme");
    }

    @ParameterizedTest(name = "en-tête {0}")
    @ValueSource(strings = {"X-Original-URL", "X-Rewrite-URL", "X-Forwarded-Prefix", "X-Forwarded-User",
        "X-Remote-User", "X-HTTP-Method-Override", "X-Forwarded-Proto", "Forwarded", "X-Correlation-ID"})
    @DisplayName("En-tête choisi par le client (réécriture d'URL, identité, méthode) : sans effet, 401")
    void clientChosenHeadersHaveNoEffect(String header) throws ReflectiveOperationException {
        String value = switch (header) {
            case "X-Original-URL", "X-Rewrite-URL", "X-Forwarded-Prefix" -> "/api/health";
            case "X-HTTP-Method-Override" -> "OPTIONS";
            case "X-Forwarded-Proto" -> "https";
            case "Forwarded" -> "for=127.0.0.1;proto=https;host=iam.medimage.localhost";
            case "X-Correlation-ID" -> "0f8e6d4c-aaaa-bbbb-cccc-0123456789ab";
            default -> "u-admin";
        };
        assertEquals(401, run(new FakeRequest().header(header, value)), "sans jeton");
        assertEquals(401, run(new FakeRequest().header(header, value)
                .header(HttpHeaders.AUTHORIZATION, "Bearer v4.public.AAAA")), "jeton invalide");
    }
}
