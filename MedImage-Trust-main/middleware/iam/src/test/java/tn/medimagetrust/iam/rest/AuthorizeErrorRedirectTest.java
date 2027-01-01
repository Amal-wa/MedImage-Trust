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

import java.security.SecureRandom;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

/**
 * Refus de {@code POST /oauth/authorize} renvoyés au client (RFC 6749 §4.1.2.1) : redirection 303 vers la
 * {@code redirect_uri} enregistrée avec {@code error}, {@code state} et {@code iss} quand le client et la
 * {@code redirect_uri} sont valides ; erreur JSON sans redirection sinon. Chaque cause d'échec d'identification
 * donne exactement la même réponse, avec un seul Argon2id.
 */
class AuthorizeErrorRedirectTest {

    private static final AtomicInteger IP = new AtomicInteger(1);
    private static final String STATE = "etat-redirection-0123456789";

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
        return "192.0." + ((n >> 8) & 0x0f) + "." + (n & 0xff);
    }

    private static String challenge() {
        byte[] b = new byte[32];
        new SecureRandom().nextBytes(b);
        return Pkce.challengeOf(Base64Url.encode(b));
    }

    private Response authorize(String clientId, String redirect, String state, String tenant, String login,
                               String password, String totp) {
        MultivaluedMap<String, String> form = TestSupport.form("response_type", "code", "client_id", clientId,
                "redirect_uri", redirect, "state", state, "code_challenge", challenge(), "code_challenge_method",
                "S256", "tenant", tenant, "username", login, "password", password, "totp", totp);
        return oauth.authorize(form, TestSupport.connection(freshIp()));
    }

    private Response wrongPassword(String clientId, String redirect) {
        return authorize(clientId, redirect, STATE, alice.tenant().toString(), alice.login(),
                f.randomPasswordText(), "000000");
    }

    private static String headers(Response r) {
        Map<String, List<Object>> m = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        m.putAll(r.getHeaders());
        return m.toString();
    }

    @Test
    @DisplayName("Identification refusée : 303 vers la redirect_uri enregistrée avec error=access_denied, le state "
            + "reçu et iss ; sans code, sans cache, sans référent")
    void refusalRedirectsWithErrorAndState() {
        int codes = f.store.authCodeCount();
        Response r = wrongPassword(IamFixture.CLIENT_ID, IamFixture.REDIRECT);
        assertEquals("access_denied", TestSupport.authorizeError(r));
        assertEquals(IamFixture.REDIRECT + "?error=access_denied&state=" + STATE + "&iss="
                + java.net.URLEncoder.encode(IamFixture.ISSUER, java.nio.charset.StandardCharsets.UTF_8),
                r.getHeaderString("Location"));
        assertEquals("no-store", r.getHeaderString("Cache-Control"));
        assertEquals("no-referrer", r.getHeaderString("Referrer-Policy"));
        assertNull(r.getEntity(), "aucun corps");
        assertEquals(codes, f.store.authCodeCount(), "aucun code stocké");
    }

    @Test
    @DisplayName("Seconde redirect_uri enregistrée : le refus revient à celle-ci, pas à la première")
    void refusalUsesTheRegisteredValueReceived() {
        String other = "https://www.medimage.test/autre";
        Response r = wrongPassword(IamFixture.CLIENT_ID, other);
        assertEquals("access_denied", TestSupport.authorizeError(r, other));
    }

    @Test
    @DisplayName("redirect_uri ou client_id non enregistrés : erreur JSON affichée par iam, jamais de redirection, "
            + "même avec un mauvais mot de passe")
    void noRedirectWhenClientOrRedirectInvalid() {
        Map<String, Response> cases = new LinkedHashMap<>();
        cases.put("redirect_uri étrangère", wrongPassword(IamFixture.CLIENT_ID, "https://evil.example/connexion/retour"));
        cases.put("redirect_uri avec / final", wrongPassword(IamFixture.CLIENT_ID, IamFixture.REDIRECT + "/"));
        cases.put("redirect_uri absente", wrongPassword(IamFixture.CLIENT_ID, null));
        cases.put("client_id inconnu", wrongPassword("autre-client", IamFixture.REDIRECT));
        cases.put("client_id absent", wrongPassword(null, IamFixture.REDIRECT));
        cases.forEach((label, r) -> {
            assertEquals(400, r.getStatus(), label);
            assertEquals("{\"error\":\"invalid_request\"}", r.getEntity(), label);
            assertNull(r.getHeaderString("Location"), label + " : aucune redirection");
        });
    }

    @Test
    @DisplayName("state mal formé avec client et redirect_uri valides : invalid_request renvoyé sans state")
    void malformedStateNotReflected() {
        Response r = authorize(IamFixture.CLIENT_ID, IamFixture.REDIRECT, "court<script>", alice.tenant().toString(),
                alice.login(), alice.passwordText(), f.totpNow(alice));
        assertEquals("invalid_request", TestSupport.authorizeError(r));
        assertNull(TestSupport.locationParam(r, "state"), "state mal formé : jamais repris");
    }

    @Test
    @DisplayName("Mot de passe faux, TOTP faux, compte inconnu, tenant inconnu, tenant suspendu (identifiants "
            + "justes) : même redirection (statut et en-têtes identiques), un Argon2id chacun, aucun code")
    void sameResponseForEveryCause() {
        UUID suspended = f.newTenant("hopital-suspendu-redirection");
        IamFixture.TestAccount carol = f.createAccount(suspended, "clinicien-suspendu", List.of(Roles.CLINICIEN));
        f.store.suspendTenant(suspended);
        String tenant = alice.tenant().toString();
        int codes = f.store.authCodeCount();

        long before = f.hasher.computations();
        Response reference = authorize(IamFixture.CLIENT_ID, IamFixture.REDIRECT, STATE, tenant, alice.login(),
                f.randomPasswordText(), "000000");
        assertEquals("access_denied", TestSupport.authorizeError(reference));
        assertEquals(STATE, TestSupport.locationParam(reference, "state"));
        long expected = before + 1;
        assertEquals(expected, f.hasher.computations());

        String badTotp = "000000".equals(f.totpNow(alice)) ? "111111" : "000000";
        Map<String, Response> cases = new LinkedHashMap<>();
        cases.put("TOTP faux", authorize(IamFixture.CLIENT_ID, IamFixture.REDIRECT, STATE, tenant, alice.login(),
                alice.passwordText(), badTotp));
        cases.put("compte inconnu", authorize(IamFixture.CLIENT_ID, IamFixture.REDIRECT, STATE, tenant,
                "compte-inconnu", f.randomPasswordText(), "000000"));
        cases.put("tenant inconnu", authorize(IamFixture.CLIENT_ID, IamFixture.REDIRECT, STATE,
                UUID.randomUUID().toString(), alice.login(), alice.passwordText(), f.totpNow(alice)));
        cases.put("tenant suspendu", authorize(IamFixture.CLIENT_ID, IamFixture.REDIRECT, STATE,
                suspended.toString(), carol.login(), carol.passwordText(), f.totpNow(carol)));
        for (Map.Entry<String, Response> e : cases.entrySet()) {
            Response r = e.getValue();
            expected++;
            assertEquals(reference.getStatus(), r.getStatus(), e.getKey());
            assertEquals(headers(reference), headers(r), e.getKey());
            assertNull(r.getEntity(), e.getKey());
        }
        assertEquals(expected, f.hasher.computations(), "un Argon2id par essai : même temps de réponse");
        assertEquals(codes, f.store.authCodeCount(), "aucun code émis");
    }
}
