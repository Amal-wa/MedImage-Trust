package tn.medimagetrust.common.error;

import jakarta.enterprise.inject.Instance;
import jakarta.validation.ConstraintViolationException;
import jakarta.ws.rs.ForbiddenException;
import jakarta.ws.rs.NotAuthorizedException;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.WebApplicationException;
import jakarta.ws.rs.container.ContainerResponseContext;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.log.Correlation;
import tn.medimagetrust.common.log.LogCapture;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.security.TokenSecurityContext;
import tn.medimagetrust.common.testsupport.RecordingAuditSink;
import tn.medimagetrust.common.testsupport.TestTokens;

import java.lang.reflect.Proxy;
import java.sql.SQLException;
import java.util.List;
import java.util.Locale;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Tag("OWASP-A05")
@DisplayName("Erreurs RFC 9457 : titres génériques, rien de l'exception dans la réponse, no-store")
class ExceptionMappersTest {

    private static final String SQL = "SELECT * FROM users WHERE email='jean@hopital.tn'";

    @AfterEach
    void clear() {
        Correlation.clear();
    }

    private static String body(Response r) {
        return (String) r.getEntity();
    }

    private static void assertGeneric(Response r, int status) {
        assertEquals(status, r.getStatus());
        assertEquals(Problem.MEDIA_TYPE, r.getMediaType().toString());
        assertEquals("no-store", r.getHeaderString(HttpHeaders.CACHE_CONTROL));
        String b = body(r);
        assertTrue(b.startsWith("{\"type\":\"about:blank\",\"title\":\"" + Problems.title(status) + "\",\"status\":"
                + status), b);
        String lower = b.toLowerCase(Locale.ROOT);
        for (String forbidden : List.of("select", "users", "exception", "java.", "tn.medimagetrust", "/etc/",
                "localhost", "at ", "jean")) {
            assertFalse(lower.contains(forbidden), "fuite « " + forbidden + " » : " + b);
        }
    }

    @Tag("SEC-A07")
    @Test
    @DisplayName("Throwable portant du SQL : 500 « Erreur interne », corps sans ce texte, cause journalisée avec la corrélation")
    void throwableWithSql() {
        Correlation.set("corr-12345678");
        try (LogCapture capture = new LogCapture()) {
            Response r = new ThrowableMapper().toResponse(new IllegalStateException(SQL, new SQLException(SQL)));
            assertGeneric(r, 500);
            assertTrue(body(r).contains("\"correlationId\":\"corr-12345678\""));
            String line = capture.lines().getLast();
            assertTrue(line.startsWith("[corr=corr-12345678]"), line);
            assertTrue(line.contains("SELECT * FROM users"), "la cause complète est dans le journal");
        }
    }

    @ParameterizedTest
    @CsvSource({"400,Requête invalide", "401,Authentification requise", "403,Accès refusé",
            "404,Ressource introuvable", "409,Conflit", "413,Fichier trop volumineux",
            "415,Type de contenu non pris en charge", "422,Requête non traitable", "429,Trop de requêtes",
            "503,Service indisponible", "418,Requête invalide", "502,Erreur interne"})
    @DisplayName("WebApplicationException : son statut, titre générique, message jamais repris")
    void webApplicationException(int status, String title) {
        WebApplicationExceptionMapper mapper = new WebApplicationExceptionMapper();
        mapper.securityContext = authenticated();
        Response r = mapper.toResponse(new WebApplicationException(SQL + " /etc/passwd localhost", status));
        assertGeneric(r, status);
        assertEquals(title, Problems.title(status));
    }

    @Test
    @DisplayName("En-têtes sûrs conservés (WWW-Authenticate, Retry-After), entité d'origine jamais reprise")
    void safeHeadersKept() {
        WebApplicationExceptionMapper mapper = new WebApplicationExceptionMapper();
        Response original = Response.status(429).header(HttpHeaders.RETRY_AFTER, "30")
                .header("X-Debug", "db=prod-01").entity(SQL).build();
        Response r = mapper.toResponse(new WebApplicationException(original));
        assertGeneric(r, 429);
        assertEquals("30", r.getHeaderString(HttpHeaders.RETRY_AFTER));
        assertEquals(null, r.getHeaderString("X-Debug"));
        Response unauth = mapper.toResponse(new NotAuthorizedException("Bearer error=\"invalid_token\""));
        assertGeneric(unauth, 401);
        assertEquals("Bearer error=\"invalid_token\"", unauth.getHeaderString(HttpHeaders.WWW_AUTHENTICATE));
    }

    @Test
    @DisplayName("403 du filtre de rôles sans principal : 401 avec WWW-Authenticate: Bearer ; avec principal : 403")
    void forbiddenWithoutPrincipalBecomes401() {
        WebApplicationExceptionMapper mapper = new WebApplicationExceptionMapper();
        Response anonymous = mapper.toResponse(new ForbiddenException("Access forbidden: role not allowed"));
        assertGeneric(anonymous, 401);
        assertEquals("Bearer", anonymous.getHeaderString(HttpHeaders.WWW_AUTHENTICATE));
        mapper.securityContext = authenticated();
        Response denied = mapper.toResponse(new ForbiddenException("Access forbidden: role not allowed"));
        assertGeneric(denied, 403);
        assertFalse(body(denied).contains("role"));
    }

    @Test
    @DisplayName("403 avec un principal du jeton : ACCESS_DENIED audité dans son tenant ; sans principal : rien")
    void forbiddenIsAudited() {
        RecordingAuditSink audit = new RecordingAuditSink();
        WebApplicationExceptionMapper mapper = new WebApplicationExceptionMapper();
        mapper.auditSinks = single(audit);
        mapper.securityContext = TokenSecurityContext.anonymous(true);
        assertGeneric(mapper.toResponse(new ForbiddenException()), 401);
        assertTrue(audit.events().isEmpty());

        mapper.securityContext = new TokenSecurityContext(new MedImagePrincipal("u-7f3a9c", TestTokens.TENANT_ID,
                Set.of(Roles.CLINICIEN), null, TestTokens.NOW, List.of("pwd", "otp"), "jti-1"), true);
        assertGeneric(mapper.toResponse(new ForbiddenException()), 403);
        assertEquals(1, audit.events().size());
        AuditEvent e = audit.events().getLast();
        assertEquals(AuditEventType.ACCESS_DENIED, e.type());
        assertEquals("forbidden", e.reason());
        assertEquals("u-7f3a9c", e.actor());
        assertEquals(TestTokens.TENANT_ID, e.tenant());

        assertGeneric(mapper.toResponse(new NotFoundException()), 404);
        assertEquals(1, audit.events().size(), "seul un 403 est audité ici");
    }

    /** Instance CDI d'un seul bean. */
    @SuppressWarnings("unchecked")
    private static Instance<AuditSink> single(AuditSink sink) {
        return (Instance<AuditSink>) Proxy.newProxyInstance(ExceptionMappersTest.class.getClassLoader(),
                new Class<?>[] {Instance.class}, (p, m, a) -> switch (m.getName()) {
                    case "isResolvable" -> true;
                    case "get" -> sink;
                    default -> throw new UnsupportedOperationException(m.getName());
                });
    }

    @Test
    @DisplayName("ConstraintViolationException : 400 sans nom de champ ni valeur reçue")
    void constraintViolation() {
        Response r = new ConstraintViolationExceptionMapper().toResponse(
                new ConstraintViolationException("email: jean@hopital.tn ne correspond pas à users.email", Set.of()));
        assertGeneric(r, 400);
        assertFalse(body(r).contains("email"));
    }

    @Test
    @DisplayName("Toute réponse d'erreur reçoit Cache-Control: no-store ; une réponse 200 n'est pas touchée")
    void errorNoStore() {
        for (int status : new int[] {200, 404}) {
            MultivaluedMap<String, Object> headers = new MultivaluedHashMap<>();
            headers.putSingle(HttpHeaders.CACHE_CONTROL, "public, max-age=60");
            ContainerResponseContext response = (ContainerResponseContext) Proxy.newProxyInstance(
                    getClass().getClassLoader(), new Class<?>[] {ContainerResponseContext.class},
                    (p, m, a) -> switch (m.getName()) {
                        case "getHeaders" -> headers;
                        case "getStatus" -> status;
                        default -> throw new UnsupportedOperationException(m.getName());
                    });
            new ErrorNoStoreFilter().filter(null, response);
            assertEquals(status == 200 ? "public, max-age=60" : "no-store", headers.getFirst(HttpHeaders.CACHE_CONTROL));
        }
    }

    @Test
    @DisplayName("JSON du problème : caractères spéciaux échappés")
    void jsonEscaping() {
        assertEquals("\"a\\\"b\\\\c\\n\\u0001\"", JsonText.quote("a\"b\\c\n\u0001"));
    }

    private static TokenSecurityContext authenticated() {
        return new TokenSecurityContext(new MedImagePrincipal("u-1", TestTokens.TENANT_ID, Set.of(), null, null, List.of(), "j"), true);
    }
}
