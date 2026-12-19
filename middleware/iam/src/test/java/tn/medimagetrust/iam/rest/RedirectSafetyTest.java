package tn.medimagetrust.iam.rest;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.token.Base64Url;
import tn.medimagetrust.iam.oauth.Pkce;
import tn.medimagetrust.iam.testsupport.IamFixture;
import tn.medimagetrust.iam.testsupport.TestSupport;

import java.net.URI;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Redirections de {@code /oauth/authorize} (CodeQL {@code java/unvalidated-url-redirection}) : seule la
 * {@code redirect_uri} enregistrée, comparée caractère pour caractère, est utilisée ; une valeur qui en diffère d'un
 * détail ne donne aucune redirection. Les paramètres sont encodés par {@code UriBuilder} : aucune valeur ne peut
 * ajouter un paramètre, un fragment ou une ligne.
 */
@DisplayName("Redirections d'/oauth/authorize : redirect_uri enregistrée seule, paramètres encodés")
class RedirectSafetyTest {

    private static final AtomicInteger IP = new AtomicInteger(1);
    private static final String STATE = "etat-redirection-0123456789";
    /** Valeur hostile : séparateurs de paramètres, fragment, retour à la ligne, gabarit, pourcentage. */
    private static final String HOSTILE = "a&code=volé=1#frag\r\nLocation: https://evil.example/{x}%41";

    private IamFixture f;
    private OAuthResource oauth;
    private IamFixture.TestAccount alice;

    @BeforeEach
    void setUp() {
        f = new IamFixture();
        oauth = new OAuthResource(f.components, f.clock);
        alice = f.createAccount("clinicien-h1", List.of(Roles.CLINICIEN));
    }

    private static String freshIp() {
        int n = IP.getAndIncrement();
        return "192.0.2." + (n % 250 + 1);
    }

    private static String challenge() {
        byte[] b = new byte[32];
        new SecureRandom().nextBytes(b);
        return Pkce.challengeOf(Base64Url.encode(b));
    }

    /** Bons identifiants et bon TOTP : seule la redirect_uri ou le state varient. */
    private Response authorize(String redirect, String state) {
        MultivaluedMap<String, String> form = TestSupport.form("response_type", "code", "client_id",
                IamFixture.CLIENT_ID, "redirect_uri", redirect, "state", state, "code_challenge", challenge(),
                "code_challenge_method", "S256", "tenant", alice.tenant().toString(), "username", alice.login(),
                "password", alice.passwordText(), "totp", f.totpNow(alice));
        return oauth.authorize(form, TestSupport.connection(freshIp()));
    }

    /** Noms des paramètres de la requête de Location, dans l'ordre. */
    private static List<String> paramNames(Response r) {
        List<String> names = new ArrayList<>();
        for (String pair : URI.create(r.getHeaderString("Location")).getRawQuery().split("&")) {
            names.add(pair.substring(0, pair.indexOf('=')));
        }
        return names;
    }

    @Test
    @DisplayName("redirect_uri différente d'un caractère, avec fragment, autre casse, port, chemin en plus ou autre "
            + "encodage : aucune redirection, erreur JSON, aucun code (identifiants justes)")
    void nearMissRedirectUrisRefused() {
        String r = IamFixture.REDIRECT; // https://www.medimage.test/connexion/retour
        Map<String, String> cases = new LinkedHashMap<>();
        cases.put("un caractère de plus", r + "x");
        cases.put("un caractère de moins", r.substring(0, r.length() - 1));
        cases.put("un caractère changé", r.replace("retour", "retoue"));
        cases.put("fragment", r + "#x");
        cases.put("fragment vide", r + "#");
        cases.put("hôte en majuscules", r.replace("www.medimage.test", "WWW.MEDIMAGE.TEST"));
        cases.put("chemin en majuscules", r.replace("retour", "Retour"));
        cases.put("schéma en majuscules", r.replace("https:", "HTTPS:"));
        cases.put("port 443 explicite", r.replace("medimage.test/", "medimage.test:443/"));
        cases.put("autre port", r.replace("medimage.test/", "medimage.test:8443/"));
        cases.put("chemin en plus", r + "/x");
        cases.put("barre finale", r + "/");
        cases.put("barre encodée", r.replace("connexion/retour", "connexion%2Fretour"));
        cases.put("lettre encodée", r.replace("retour", "%72etour"));
        cases.put("point encodé dans l'hôte", r.replace("www.medimage", "www%2Emedimage"));
        cases.put("segment point", r.replace("/connexion/", "/connexion/./"));
        cases.put("requête ajoutée", r + "?next=https://evil.example");
        cases.put("identifiants dans l'URL", r.replace("https://", "https://evil.example@"));
        cases.put("http au lieu de https", r.replace("https:", "http:"));
        cases.put("espace final", r + " ");
        int codes = f.store.authCodeCount();
        cases.forEach((label, uri) -> {
            Response resp = authorize(uri, STATE);
            assertEquals(400, resp.getStatus(), label);
            assertEquals("{\"error\":\"invalid_request\"}", resp.getEntity(), label);
            assertNull(resp.getHeaderString("Location"), label + " : aucune redirection");
        });
        assertEquals(codes, f.store.authCodeCount(), "aucun code émis");
        assertEquals("code", paramNames(authorize(r, STATE)).getFirst(), "la valeur exacte aboutit");
    }

    @Test
    @DisplayName("state avec & = # et retour à la ligne : refusé (invalid_request), jamais repris, aucun paramètre "
            + "injecté")
    void hostileStateNotReflected() {
        for (String state : new String[] {HOSTILE, "etat-de-test-0123&code=x", "etat-de-test-0123#x",
            "etat-de-test-0123\nLocation: x", "etat-de-test-0123=1"}) {
            Response r = authorize(IamFixture.REDIRECT, state);
            assertEquals("invalid_request", TestSupport.authorizeError(r), state);
            assertEquals(List.of("error", "iss"), paramNames(r), "seuls error et iss : " + state);
            assertNull(URI.create(r.getHeaderString("Location")).getRawFragment(), "aucun fragment");
        }
    }

    @Test
    @DisplayName("Fonction unique de redirection : valeurs permises encodées, un paramètre chacune, sans fragment")
    void builderEncodesValues() {
        Map<String, String> params = new LinkedHashMap<>();
        params.put("code", "v4.local.abc-DEF_123");
        params.put("state", "etat~de.test_0123-456789");
        params.put("iss", IamFixture.ISSUER);
        Response r = HttpSupport.authorizeRedirect(IamFixture.REDIRECT, params, null);
        assertEquals(303, r.getStatus());
        String location = r.getHeaderString("Location");
        assertTrue(location.startsWith(IamFixture.REDIRECT + "?"), location);
        assertEquals(List.of("code", "state", "iss"), paramNames(r));
        assertEquals("etat~de.test_0123-456789", TestSupport.locationParam(r, "state"));
        assertEquals("v4.local.abc-DEF_123", TestSupport.locationParam(r, "code"));
        assertEquals(IamFixture.ISSUER, TestSupport.locationParam(r, "iss"));
        assertTrue(location.contains("iss=https%3A%2F%2F"), "iss encodé : " + location);
        assertNull(URI.create(location).getRawFragment());
        assertEquals("no-store", r.getHeaderString("Cache-Control"));
        assertNull(r.getHeaderString("Retry-After"));
    }

    @Test
    @DisplayName("Fonction unique de redirection : toute valeur hostile (&, =, #, retour à la ligne, accolades, autre "
            + "hôte) est refusée avant la construction, aucune redirection")
    void builderRefusesHostileValues() {
        Map<String, Map<String, String>> cases = new LinkedHashMap<>();
        cases.put("state hostile", Map.of("state", HOSTILE));
        cases.put("state avec &", Map.of("state", "etat-de-test-0123&code=x"));
        cases.put("state avec #", Map.of("state", "etat-de-test-0123#x"));
        cases.put("state avec retour à la ligne", Map.of("state", "etat-de-test-0123\r\nX: y"));
        cases.put("state avec accolades", Map.of("state", "etat-de-test-{code}"));
        cases.put("code avec &", Map.of("code", "v4.local.abc&state=x"));
        cases.put("error avec =", Map.of("error", "access_denied=1"));
        cases.put("iss d'un autre hôte avec chemin", Map.of("iss", "https://evil.example/x"));
        cases.put("iss en http", Map.of("iss", "http://iam.medimage.test"));
        cases.put("valeur nulle", java.util.Collections.singletonMap("state", null));
        cases.forEach((label, params) -> assertThrows(IllegalArgumentException.class,
                () -> HttpSupport.authorizeRedirect(IamFixture.REDIRECT, params, null), label));
    }

    @Test
    @DisplayName("Registre des clients : recherche par client_id ; la redirect_uri rendue est l'instance de la "
            + "configuration, jamais la chaîne reçue ; validState ne rend qu'un state bien formé")
    void registryReturnsConfiguredInstance() {
        tn.medimagetrust.iam.oauth.OAuthSettings settings = f.components.services().orElseThrow().settings();
        String received = new String(IamFixture.REDIRECT.toCharArray()); // même texte, autre objet (comme la requête)
        String result = settings.client(IamFixture.CLIENT_ID).orElseThrow().registeredRedirect(received)
                .orElseThrow();
        assertEquals(IamFixture.REDIRECT, result);
        assertTrue(result != received, "valeur de la configuration, pas la chaîne reçue");
        assertTrue(settings.redirectUris().stream().anyMatch(configured -> configured == result),
                "instance de la configuration");
        assertTrue(settings.client("autre-client").isEmpty(), "client inconnu");
        assertTrue(settings.client(null).isEmpty(), "client absent");
        assertTrue(settings.client(IamFixture.CLIENT_ID).orElseThrow()
                .registeredRedirect(IamFixture.REDIRECT + "#x").isEmpty());
        for (String bad : new String[] {null, "", "court", HOSTILE, "etat-de-test-0123&code=x",
            "etat-de-test-0123\nx"}) {
            assertTrue(tn.medimagetrust.iam.oauth.OAuthService.validState(bad).isEmpty(), String.valueOf(bad));
        }
        assertEquals(STATE, tn.medimagetrust.iam.oauth.OAuthService.validState(STATE).orElseThrow());
    }

    @Test
    @DisplayName("Fonction unique de redirection : requête existante de la redirect_uri enregistrée gardée, "
            + "Retry-After arrondi, nom de paramètre inconnu refusé")
    void builderKeepsRegisteredQueryAndRefusesUnknownNames() {
        Map<String, String> params = new LinkedHashMap<>();
        params.put("error", "temporarily_unavailable");
        params.put("iss", IamFixture.ISSUER);
        Response r = HttpSupport.authorizeRedirect("https://www.medimage.test/retour?app=pwa", params,
                Duration.ofMillis(60_001));
        assertEquals(List.of("app", "error", "iss"), paramNames(r));
        assertEquals("61", r.getHeaderString("Retry-After"));
        assertThrows(IllegalArgumentException.class, () -> HttpSupport.authorizeRedirect(IamFixture.REDIRECT,
                Map.of("next", "https://evil.example"), null));
    }
}
