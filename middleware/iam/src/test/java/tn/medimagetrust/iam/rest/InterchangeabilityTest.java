package tn.medimagetrust.iam.rest;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.NewCookie;
import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.common.security.FingerprintCookie;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.token.Base64Url;
import tn.medimagetrust.iam.oauth.Pkce;
import tn.medimagetrust.iam.testsupport.IamFixture;
import tn.medimagetrust.iam.testsupport.TestSupport;

import java.net.URI;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Interchangeabilité de deux instances d'iam (sans état) : objets distincts ({@link IamFixture#sibling()} : services,
 * émetteur, chiffrement des codes et jetons construits à neuf), mêmes données partagées (comptes, compteurs, liste de
 * révocation) et mêmes clés. Un répartiteur peut envoyer chaque requête à l'une ou à l'autre. La même preuve, sur
 * PostgreSQL avec deux unités de persistance et un magasin de clés PKCS#12 commun :
 * {@code it.PostgresInterchangeabilityTest}.
 */
@Tag("SEC02")
@DisplayName("iam sans état : deux instances indépendantes, mêmes données et mêmes clés, interchangeables")
class InterchangeabilityTest {

    private static final Pattern ACCESS = Pattern.compile("\"access_token\":\"([^\"]+)\"");
    private static final AtomicInteger IP = new AtomicInteger(1);

    private IamFixture a;
    private IamFixture b;
    private OAuthResource oauthA;
    private OAuthResource oauthB;
    private IamFixture.TestAccount alice;

    @BeforeEach
    void setUp() {
        a = new IamFixture();
        b = a.sibling();
        oauthA = new OAuthResource(a.components, a.clock);
        oauthB = new OAuthResource(b.components, b.clock);
        alice = a.createAccount("clinicien-h1", List.of(Roles.CLINICIEN));
    }

    @Test
    @DisplayName("Les deux instances sont des objets distincts (services, émetteur) sur les mêmes données")
    void distinctObjects() {
        assertNotSame(a.components, b.components);
        assertNotSame(a.components.services().orElseThrow().oauth(), b.components.services().orElseThrow().oauth());
        assertNotSame(a.hasher, b.hasher);
        assertNotSame(a.cipher, b.cipher);
        assertTrue(b.store.findAccountByLogin(b.tenant, alice.login()).isPresent(), "compte créé sur A, vu par B");
    }

    @Test
    @DisplayName("Code émis par A, échangé sur B ; rafraîchissement émis par B, utilisé sur A ; jeton accepté par api")
    void codeAndRefreshAcrossInstances() {
        String v = verifier();
        String code = code(authorize(oauthA, a, alice, v));
        Response tokens = exchange(oauthB, code, v);
        String access = accessToken(tokens);
        assertEquals(200, whoami(access, cookie(tokens, FingerprintCookie.NAME)), "jeton émis par B, vu par api");

        a.clock.advance(Duration.ofMinutes(1));
        Response rotated = refresh(oauthA, cookie(tokens, HttpSupport.REFRESH_COOKIE));
        assertEquals(200, rotated.getStatus(), "rafraîchissement émis par B, utilisé sur A");
        Response again = refresh(oauthB, cookie(rotated, HttpSupport.REFRESH_COOKIE));
        assertEquals(200, again.getStatus(), "rafraîchissement émis par A, utilisé sur B");
    }

    @Test
    @DisplayName("Code échangé sur A puis rejoué sur B : rejeu détecté, famille révoquée (jeton d'accès refusé par api)")
    void codeReplayAcrossInstances() {
        String v = verifier();
        String code = code(authorize(oauthA, a, alice, v));
        Response first = exchange(oauthA, code, v);
        String access = accessToken(first);
        String fgp = cookie(first, FingerprintCookie.NAME);
        assertEquals(200, whoami(access, fgp));
        Response replay = exchange(oauthB, code, v);
        assertEquals("{\"error\":\"invalid_grant\"}", replay.getEntity());
        assertEquals(401, whoami(access, fgp), "famille révoquée par B, refusée partout");
        assertEquals(400, refresh(oauthA, cookie(first, HttpSupport.REFRESH_COOKIE)).getStatus(),
                "jeton de rafraîchissement de la famille refusé sur A");
    }

    @Test
    @DisplayName("Rafraîchissement utilisé sur A puis réutilisé sur B : réutilisation détectée, famille révoquée")
    void refreshReuseAcrossInstances() {
        String v = verifier();
        Response tokens = exchange(oauthA, code(authorize(oauthA, a, alice, v)), v);
        String r1 = cookie(tokens, HttpSupport.REFRESH_COOKIE);
        Response rotated = refresh(oauthA, r1);
        assertEquals(200, rotated.getStatus());
        String access2 = accessToken(rotated);
        String fgp2 = cookie(rotated, FingerprintCookie.NAME);
        assertEquals(200, whoami(access2, fgp2));
        assertEquals("{\"error\":\"invalid_grant\"}", refresh(oauthB, r1).getEntity(), "réutilisation sur B");
        assertEquals(401, whoami(access2, fgp2), "jeton d'accès le plus récent révoqué");
        assertEquals(400, refresh(oauthA, cookie(rotated, HttpSupport.REFRESH_COOKIE)).getStatus(),
                "jeton de rafraîchissement le plus récent refusé sur A");
    }

    @Test
    @DisplayName("Durées du rafraîchissement, instances alternées : 15 min d'inactivité, 8 h au total depuis la connexion")
    void refreshLifetime() {
        String v = verifier();
        Response idle = exchange(oauthA, code(authorize(oauthA, a, alice, v)), v);
        a.clock.advance(Duration.ofMinutes(15).plusSeconds(1));
        assertEquals("{\"error\":\"invalid_grant\"}",
                refresh(oauthB, cookie(idle, HttpSupport.REFRESH_COOKIE)).getEntity(), "inactif plus de 15 min");

        Instant end = a.clock.instant().truncatedTo(ChronoUnit.SECONDS).plus(Duration.ofHours(8));
        String v2 = verifier();
        String current = cookie(exchange(oauthA, code(authorize(oauthA, a, alice, v2)), v2),
                HttpSupport.REFRESH_COOKIE);
        int n = 0;
        while (Duration.between(a.clock.instant(), end).compareTo(Duration.ofMinutes(14)) > 0) {
            a.clock.advance(Duration.ofMinutes(14));
            Response r = refresh(n++ % 2 == 0 ? oauthB : oauthA, current);
            assertEquals(200, r.getStatus(), "rafraîchi toutes les 14 min, avant 8 h");
            current = cookie(r, HttpSupport.REFRESH_COOKIE);
        }
        a.clock.set(end.minusSeconds(1));
        Response last = refresh(oauthA, current);
        assertEquals(200, last.getStatus(), "dernière seconde des 8 h");
        a.clock.set(end.plusSeconds(1));
        assertEquals("{\"error\":\"invalid_grant\"}",
                refresh(oauthB, cookie(last, HttpSupport.REFRESH_COOKIE)).getEntity(),
                "8 h écoulées : refusé, même rafraîchi juste avant");
        assertTrue(n > 30, "famille prolongée par rotation jusqu'à la limite");
    }

    @Test
    @DisplayName("Ralentissement partagé : 5 échecs sur A (même adresse) → ralentissement sur B ; échecs du compte alternés "
            + "A/B → attente sur les deux, bon mot de passe refusé")
    void sharedThrottle() {
        for (int i = 0; i < 5; i++) {
            IamFixture f = i % 2 == 0 ? a : b;
            OAuthResource o = i % 2 == 0 ? oauthA : oauthB;
            assertEquals("access_denied", TestSupport.authorizeError(wrongPassword(o, f, "inconnu-" + i,
                    "203.0.113.77")));
        }
        Response blocked = wrongPassword(oauthB, b, "inconnu-x", "203.0.113.77");
        assertEquals("temporarily_unavailable", TestSupport.authorizeError(blocked), "compteur par adresse partagé");
        assertNotNull(blocked.getHeaderString("Retry-After"), "délai du ralentissement");

        Response reference = wrongPassword(oauthA, a, alice.login(), freshIp());
        for (int i = 1; i < 5; i++) {
            IamFixture f = i % 2 == 0 ? a : b;
            wrongPassword(i % 2 == 0 ? oauthA : oauthB, f, alice.login(), freshIp());
        }
        assertTrue(a.store.findAccount(alice.tenant(), alice.id()).orElseThrow().throttle().lockedUntil() != null,
                "5 échecs du compte répartis sur A et B : attente imposée");
        Response lockedOnB = oauthB.authorize(form(b.tenant, alice.login(), alice.passwordText(), b.totpNow(alice),
                Pkce.challengeOf(verifier())), TestSupport.connection(freshIp()));
        assertEquals("access_denied", TestSupport.authorizeError(reference));
        assertEquals("access_denied", TestSupport.authorizeError(lockedOnB),
                "bon mot de passe refusé sur B pendant l'attente");
        a.clock.advance(Duration.ofSeconds(61));
        assertEquals(303, authorize(oauthA, a, alice, verifier()).getStatus(), "accepté après l'attente");
    }

    // ----------------------------------------------------------------- outils (comme EndToEndTest)

    private static String freshIp() {
        int n = IP.getAndIncrement();
        return "198.51." + ((n >> 8) & 0xff) + "." + (n & 0xff);
    }

    private static String verifier() {
        byte[] r = new byte[32];
        new SecureRandom().nextBytes(r);
        return Base64Url.encode(r);
    }

    private static MultivaluedMap<String, String> form(UUID tenant, String login, String password, String totp,
                                                       String challenge) {
        return TestSupport.form("response_type", "code", "client_id", IamFixture.CLIENT_ID, "redirect_uri",
                IamFixture.REDIRECT, "state", "etat-" + UUID.randomUUID(), "code_challenge", challenge,
                "code_challenge_method", "S256", "tenant", tenant.toString(), "username", login, "password", password,
                "totp", totp);
    }

    private static Response authorize(OAuthResource o, IamFixture f, IamFixture.TestAccount acc, String verifier) {
        Response r = o.authorize(form(acc.tenant(), acc.login(), acc.passwordText(), f.totpNow(acc),
                Pkce.challengeOf(verifier)),
                TestSupport.connection(freshIp()));
        f.clock.advance(Duration.ofSeconds(30)); // pas TOTP suivant pour la connexion d'après
        return r;
    }

    private static Response wrongPassword(OAuthResource o, IamFixture f, String login, String ip) {
        return o.authorize(form(f.tenant, login, f.randomPasswordText(), "000000", Pkce.challengeOf(verifier())),
                TestSupport.connection(ip));
    }

    private static String code(Response r) {
        assertEquals(303, r.getStatus(), "redirection attendue");
        Matcher m = Pattern.compile("(?:^|&)code=([^&]+)").matcher(URI.create(r.getHeaderString("Location"))
                .getRawQuery());
        assertTrue(m.find());
        return m.group(1);
    }

    private static Response exchange(OAuthResource o, String code, String verifier) {
        return o.token(TestSupport.form("grant_type", "authorization_code", "client_id", IamFixture.CLIENT_ID,
                "code", code, "redirect_uri", IamFixture.REDIRECT, "code_verifier", verifier), TestSupport.headers());
    }

    private static Response refresh(OAuthResource o, String refreshCookie) {
        return o.token(TestSupport.form("grant_type", "refresh_token", "client_id", IamFixture.CLIENT_ID),
                TestSupport.headers("Cookie", HttpSupport.REFRESH_COOKIE + "=" + refreshCookie, "Origin",
                        IamFixture.ORIGIN));
    }

    private static String accessToken(Response r) {
        assertEquals(200, r.getStatus(), String.valueOf(r.getEntity()));
        Matcher m = ACCESS.matcher((String) r.getEntity());
        assertTrue(m.find());
        return m.group(1);
    }

    private static String cookie(Response r, String name) {
        NewCookie c = r.getCookies().get(name);
        assertNotNull(c, "cookie " + name);
        return c.getValue();
    }

    /** api vérifie avec les clés publiques et la liste partagées. */
    private int whoami(String token, String fingerprint) {
        IamFixture.ApiRequest r = new IamFixture.ApiRequest(token, fingerprint);
        b.apiFilter().filter(r.context());
        return r.whoamiStatus();
    }
}
