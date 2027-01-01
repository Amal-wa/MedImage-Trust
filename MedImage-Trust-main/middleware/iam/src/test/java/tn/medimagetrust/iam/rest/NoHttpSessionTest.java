package tn.medimagetrust.iam.rest;

import com.tngtech.archunit.core.domain.JavaClass;
import com.tngtech.archunit.core.domain.JavaMethod;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.core.importer.ImportOption;
import jakarta.json.Json;
import jakarta.json.JsonObject;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletRequest;
import jakarta.servlet.ServletResponse;
import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.ws.rs.DELETE;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.PATCH;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.SecurityContext;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.common.security.FingerprintCookie;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.security.TokenSecurityContext;
import tn.medimagetrust.common.token.AccessTokenClaims;
import tn.medimagetrust.common.token.AccessTokenVerifier;
import tn.medimagetrust.common.token.Base64Url;
import tn.medimagetrust.iam.HealthResource;
import tn.medimagetrust.iam.mfa.Totp;
import tn.medimagetrust.iam.oauth.Pkce;
import tn.medimagetrust.iam.testsupport.IamFixture;
import tn.medimagetrust.iam.testsupport.TestSupport;
import tn.medimagetrust.iam.web.NoHttpSessionFilter;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.StringReader;
import java.lang.reflect.Proxy;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.TreeSet;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * iam sans état : <b>aucune session HTTP</b>. Chaque point d'accès est appelé (chemin nominal) avec une requête
 * servlet qui enregistre et refuse tout {@code getSession} ; aucune réponse ne porte de cookie {@code JSESSIONID}.
 * La liste des points d'accès appelés est comparée, par réflexion, à toutes les méthodes de ressource d'iam : un point
 * d'accès ajouté sans être testé ici fait échouer le test. Puis {@link NoHttpSessionFilter} lui-même.
 */
@Tag("SEC02")
@DisplayName("iam sans état : aucune session HTTP, aucun cookie JSESSIONID, sur chaque point d'accès")
class NoHttpSessionTest {

    private static final Pattern ACCESS = Pattern.compile("\"access_token\":\"([^\"]+)\"");

    /** Appels à getSession ou changeSessionId reçus par les requêtes simulées. */
    private final List<String> sessionCalls = Collections.synchronizedList(new ArrayList<>());
    private final Set<String> covered = new TreeSet<>();

    /** Requête servlet simulée qui enregistre puis refuse toute demande de session. */
    private HttpServletRequest guarded(String ip) {
        return (HttpServletRequest) Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[] {HttpServletRequest.class}, (p, m, a) -> switch (m.getName()) {
                    case "getRemoteAddr" -> ip;
                    case "getHeaders" -> Collections.emptyEnumeration();
                    case "getSession", "changeSessionId", "isRequestedSessionIdValid", "getRequestedSessionId" -> {
                        sessionCalls.add(m.getName());
                        throw new IllegalStateException("session demandée");
                    }
                    case "toString" -> "GuardedRequest";
                    case "hashCode" -> System.identityHashCode(p);
                    case "equals" -> p == a[0];
                    default -> throw new UnsupportedOperationException(m.getName());
                });
    }

    private Response checked(String endpoint, Response r) {
        covered.add(endpoint);
        for (String name : r.getCookies().keySet()) {
            assertFalse(NoHttpSessionFilter.SESSION_COOKIE.equalsIgnoreCase(name), endpoint + " : cookie " + name);
        }
        List<Object> setCookies = r.getHeaders().getOrDefault("Set-Cookie", List.of());
        for (Object c : setCookies) {
            assertFalse(String.valueOf(c).toUpperCase(Locale.ROOT).contains("JSESSIONID"), endpoint + " : " + c);
        }
        assertTrue(sessionCalls.isEmpty(), endpoint + " : " + sessionCalls);
        return r;
    }

    @Test
    @DisplayName("Chaque point d'accès, chemin nominal : aucun getSession, aucun cookie de session ; liste complète")
    void everyEndpoint() {
        IamFixture f = new IamFixture();
        IamFixture.TestAccount alice = f.createAccount("clinicien-h1", List.of(Roles.CLINICIEN));
        OAuthResource oauth = new OAuthResource(f.components, f.clock);

        assertEquals("{\"status\":\"UP\"}", new HealthResource().health());
        covered.add("HealthResource#health");
        checked("WellKnownResource#jwks", new WellKnownResource(f.components, f.clock).jwks());
        checked("WellKnownResource#metadata", new WellKnownResource(f.components, f.clock).metadata());

        String verifier = verifier();
        Response auth = checked("OAuthResource#authorize", oauth.authorize(TestSupport.form("response_type", "code",
                "client_id", IamFixture.CLIENT_ID, "redirect_uri", IamFixture.REDIRECT, "state", "etat-" + UUID.randomUUID(),
                "code_challenge", Pkce.challengeOf(verifier), "code_challenge_method", "S256", "tenant",
                alice.tenant().toString(), "username", alice.login(), "password", alice.passwordText(), "totp",
                f.totpNow(alice)), guarded("198.51.100.20")));
        assertEquals(303, auth.getStatus());
        Matcher m = Pattern.compile("(?:^|&)code=([^&]+)").matcher(URI.create(auth.getHeaderString("Location"))
                .getRawQuery());
        assertTrue(m.find());
        Response tokens = checked("OAuthResource#token", oauth.token(TestSupport.form("grant_type",
                "authorization_code", "client_id", IamFixture.CLIENT_ID, "code", m.group(1), "redirect_uri",
                IamFixture.REDIRECT, "code_verifier", verifier), TestSupport.headers()));
        String access = accessToken(tokens);
        String refresh = tokens.getCookies().get(HttpSupport.REFRESH_COOKIE).getValue();
        f.clock.advance(Duration.ofSeconds(30));
        Response rotated = checked("OAuthResource#token", oauth.token(TestSupport.form("grant_type", "refresh_token",
                "client_id", IamFixture.CLIENT_ID), TestSupport.headers("Cookie", HttpSupport.REFRESH_COOKIE + "="
                + refresh, "Origin", IamFixture.ORIGIN)));
        access = accessToken(rotated);
        refresh = rotated.getCookies().get(HttpSupport.REFRESH_COOKIE).getValue();
        String fingerprint = rotated.getCookies().get(FingerprintCookie.NAME).getValue();

        Response reauth = checked("ReauthResource#reauth", new ReauthResource(f.components, f.clock).reauth(
                TestSupport.form("password", alice.passwordText(), "totp", f.totpNow(alice)),
                TestSupport.headers("Authorization", "Bearer " + access, "Origin", IamFixture.ORIGIN),
                guarded("198.51.100.21")));
        access = accessToken(reauth);
        AccessTokenClaims claims = new AccessTokenVerifier(IamFixture.ISSUER, IamFixture.API_AUDIENCE,
                pid -> f.keys.find(pid, f.clock.instant()), f.revocations::isRevoked, f.clock).verify(access);
        SecurityContext sc = new TokenSecurityContext(MedImagePrincipal.of(claims), true);
        MfaResource mfa = new MfaResource(f.components);
        assertEquals(200, checked("MfaResource#enroll", mfa.enroll(sc)).getStatus());
        checked("MfaResource#confirm", mfa.confirm(TestSupport.form("totp", "000000"), sc));

        checked("OAuthResource#revoke", oauth.revoke(TestSupport.form(), TestSupport.headers("Authorization",
                "Bearer " + access, "Cookie", HttpSupport.REFRESH_COOKIE + "=" + refresh, "Origin", IamFixture.ORIGIN)));
        checked("LogoutResource#logout", new LogoutResource(f.components).logout(TestSupport.headers(
                "Authorization", "Bearer " + access, "Cookie", HttpSupport.REFRESH_COOKIE + "=" + refresh,
                "Origin", IamFixture.ORIGIN)));
        assertFalse(fingerprint.isEmpty());

        accounts(f);
        assertEquals(resourceMethods(), covered, "chaque méthode de ressource d'iam est appelée par ce test");
    }

    /** Comptes et activation, chemin nominal : créer, renouveler le code, activer, réinitialiser, désactiver. */
    private void accounts(IamFixture f) {
        IamFixture.TestAccount admin = f.createAccount("admin-h1", List.of(Roles.ADMINISTRATEUR));
        SecurityContext sc = new TokenSecurityContext(new MedImagePrincipal(admin.id().toString(), f.tenant,
                Set.of(Roles.ADMINISTRATEUR), "H1", f.clock.instant(), List.of("pwd", "otp"),
                UUID.randomUUID().toString()), true);
        AccountResource accounts = new AccountResource(f.components);
        ActivationResource activation = new ActivationResource(f.components);
        String id = json(201, checked("AccountResource#creerCompte", accounts.creerCompte(sc,
                guarded("198.51.100.21"), stream("{\"identifiant\":\"bob-h1\",\"roles\":[\"clinicien\"]}")))).getJsonObject("compte").getString("id");
        json(200, checked("AccountResource#listerComptes", accounts.listerComptes(sc, null, null)));
        String code = json(200, checked("AccountResource#renouvelerCode", accounts.renouvelerCode(sc,
                guarded("198.51.100.21"), id)))
                .getString("codeActivation");

        var claim = Json.createObjectBuilder().add("tenant", f.tenant.toString()).add("identifiant", "bob-h1")
                .add("code", code).build();
        byte[] secret = ActivationResourceTest.secret(json(200, checked("ActivationResource#commencerActivation",
                activation.commencerActivation(TestSupport.headers("Origin", IamFixture.ORIGIN),
                        guarded("198.51.100.22"), stream(claim.toString())))).getString("otpauthUri"));
        json(200, checked("ActivationResource#terminerActivation", activation.terminerActivation(
                TestSupport.headers("Origin", IamFixture.ORIGIN), guarded("198.51.100.22"),
                stream(Json.createObjectBuilder(claim).add("motDePasse", verifier())
                        .add("totp", Totp.code(secret, Totp.step(f.clock.instant()))).build().toString()))));

        json(200, checked("AccountResource#reinitialiserSecondFacteur", accounts.reinitialiserSecondFacteur(sc,
                guarded("198.51.100.21"), id)));
        json(200, checked("AccountResource#reinitialiserMotDePasse", accounts.reinitialiserMotDePasse(sc,
                guarded("198.51.100.21"), id)));
        json(200, checked("AccountResource#modifierCompte", accounts.modifierCompte(sc, id,
                stream("{\"actif\":false}"))));
    }

    private static InputStream stream(String body) {
        return new ByteArrayInputStream(body.getBytes(StandardCharsets.UTF_8));
    }

    private static JsonObject json(int status, Response r) {
        assertEquals(status, r.getStatus(), String.valueOf(r.getEntity()));
        try (var reader = Json.createReader(new StringReader(String.valueOf(r.getEntity())))) {
            return reader.readObject();
        }
    }

    /** Toutes les méthodes de ressource REST des classes {@code @Path} d'iam (code de production). */
    private static Set<String> resourceMethods() {
        Set<String> out = new TreeSet<>();
        for (JavaClass c : new ClassFileImporter().withImportOption(new ImportOption.DoNotIncludeTests())
                .importPackages("tn.medimagetrust.iam")) {
            if (!c.isAnnotatedWith(Path.class)) {
                continue;
            }
            for (JavaMethod method : c.getMethods()) {
                boolean http = List.of(GET.class, POST.class, PUT.class, DELETE.class, PATCH.class).stream()
                        .anyMatch(method::isAnnotatedWith);
                if (http) {
                    out.add(c.getSimpleName() + "#" + method.getName());
                }
            }
        }
        assertFalse(out.isEmpty());
        return out;
    }

    // ----------------------------------------------------------------- filtre

    private record Recorded(ServletRequest request, ServletResponse response) {
    }

    private static HttpServletResponse response(List<String> written) {
        return (HttpServletResponse) Proxy.newProxyInstance(NoHttpSessionTest.class.getClassLoader(),
                new Class<?>[] {HttpServletResponse.class}, (p, m, a) -> switch (m.getName()) {
                    case "addCookie" -> {
                        written.add("cookie " + ((Cookie) a[0]).getName());
                        yield null;
                    }
                    case "addHeader", "setHeader" -> {
                        written.add(a[0] + ": " + a[1]);
                        yield null;
                    }
                    case "toString" -> "FakeResponse";
                    case "hashCode" -> System.identityHashCode(p);
                    case "equals" -> p == a[0];
                    default -> throw new UnsupportedOperationException(m.getName());
                });
    }

    @Test
    @DisplayName("NoHttpSessionFilter : getSession() et getSession(true) lèvent, getSession(false) = null, "
            + "changeSessionId lève ; cookie JSESSIONID refusé ; le reste passe")
    void filter() throws Exception {
        List<Recorded> seen = new ArrayList<>();
        FilterChain chain = (req, res) -> seen.add(new Recorded(req, res));
        List<String> written = new ArrayList<>();
        HttpServletRequest original = TestSupport.connection("198.51.100.30");
        new NoHttpSessionFilter().doFilter(original, response(written), chain);
        assertEquals(1, seen.size(), "la requête continue");
        HttpServletRequest req = (HttpServletRequest) seen.get(0).request();
        HttpServletResponse res = (HttpServletResponse) seen.get(0).response();
        assertSame(original, ((jakarta.servlet.http.HttpServletRequestWrapper) req).getRequest());

        assertThrows(IllegalStateException.class, req::getSession);
        assertThrows(IllegalStateException.class, () -> req.getSession(true));
        assertNull(req.getSession(false));
        assertThrows(IllegalStateException.class, req::changeSessionId);
        assertFalse(req.isRequestedSessionIdValid());
        assertEquals("198.51.100.30", req.getRemoteAddr(), "le reste de la requête est inchangé");

        // Cookies fabriqués comme ceux de l'application : Secure et HttpOnly (le filtre refuse sur le seul nom).
        Cookie upper = new Cookie("JSESSIONID", "x");
        upper.setSecure(true);
        upper.setHttpOnly(true);
        Cookie lower = new Cookie("jsessionid", "x");
        lower.setSecure(true);
        lower.setHttpOnly(true);
        Cookie fingerprint = new Cookie(FingerprintCookie.NAME, "v");
        fingerprint.setSecure(true);
        fingerprint.setHttpOnly(true);
        assertThrows(IllegalStateException.class, () -> res.addCookie(upper));
        assertThrows(IllegalStateException.class, () -> res.addCookie(lower));
        assertThrows(IllegalStateException.class, () -> res.addHeader("Set-Cookie", "JSESSIONID=x; Path=/"));
        assertThrows(IllegalStateException.class, () -> res.setHeader("set-cookie", " jsessionid=x"));
        res.addCookie(fingerprint);
        res.addHeader("Set-Cookie", HttpSupport.REFRESH_COOKIE + "=v; Secure");
        res.setHeader("Cache-Control", "no-store");
        assertEquals(List.of("cookie " + FingerprintCookie.NAME, "Set-Cookie: " + HttpSupport.REFRESH_COOKIE
                + "=v; Secure", "Cache-Control: no-store"), written);
    }

    // ----------------------------------------------------------------- outils

    private static String verifier() {
        byte[] b = new byte[32];
        new SecureRandom().nextBytes(b);
        return Base64Url.encode(b);
    }

    private static String accessToken(Response r) {
        assertEquals(200, r.getStatus(), String.valueOf(r.getEntity()));
        Matcher m = ACCESS.matcher((String) r.getEntity());
        assertTrue(m.find());
        return m.group(1);
    }
}
