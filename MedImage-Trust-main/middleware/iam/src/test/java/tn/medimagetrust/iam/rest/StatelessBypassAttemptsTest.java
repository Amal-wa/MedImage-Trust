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
import tn.medimagetrust.common.token.AccessTokenVerifier;
import tn.medimagetrust.common.token.Base64Url;
import tn.medimagetrust.iam.oauth.GrantTokens;
import tn.medimagetrust.iam.oauth.PasetoGrantTokens;
import tn.medimagetrust.iam.oauth.Pkce;
import tn.medimagetrust.iam.oauth.Tenant;
import tn.medimagetrust.iam.testsupport.IamFixture;
import tn.medimagetrust.iam.testsupport.TestSigningKeyProvider;
import tn.medimagetrust.iam.testsupport.TestSupport;

import java.net.URI;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tentatives de contournement d'iam sans état, une méthode par alerte CodeQL {@code java/user-controlled-bypass} de
 * la PR iam sans état (alertes 20 à 22, verdicts dans {@code docs/revue-coherence.md}), plus la matrice de rejeu des
 * codes et des jetons de rafraîchissement : paramètre, en-tête ou cookie absent, vide, en double, mal formé, d'un
 * autre client ou d'une autre clé (déchiffrement impossible), expiré, rejoué avant ou après la purge de la liste
 * partagée. Aucune variante n'obtient de jeton ; aucun code ni jeton de rafraîchissement ne sert deux fois ; tout
 * rejeu d'un jeton authentique révoque sa famille.
 */
@Tag("SEC02")
@DisplayName("Contournements d'iam sans état : révocation, usage unique et rejeu (alertes CodeQL 20 à 22)")
class StatelessBypassAttemptsTest {

    private static final AtomicInteger IP = new AtomicInteger(1);
    private static final Pattern CODE = Pattern.compile("(?:^|&)code=([^&]+)");
    private static final Pattern ACCESS = Pattern.compile("\"access_token\":\"([^\"]+)\"");
    private static final String REFRESH = HttpSupport.REFRESH_COOKIE;

    private IamFixture f;
    private OAuthResource oauth;
    private LogoutResource logout;
    private IamFixture.TestAccount alice;

    /** Session ouverte par un échange de code : jetons, empreinte et instant de connexion. */
    private record Session(String access, String fingerprint, String refresh, Instant loginAt) {
    }

    @BeforeEach
    void setUp() {
        f = new IamFixture();
        oauth = new OAuthResource(f.components, f.clock);
        logout = new LogoutResource(f.components);
        alice = f.createAccount("clinicien-h1", List.of(Roles.CLINICIEN));
    }

    // ----------------------------------------------------------------- alertes 20 et 21 : en-tête Authorization

    @Test
    @DisplayName("Alerte 20 (OAuthService.revoke, bearerToken != null, /logout) : Authorization absent, vide, sans "
            + "jeton, autre schéma, en double, mal formé, tronqué, expiré : rien n'est révoqué ni accordé ; "
            + "jeton valide : jti et famille révoqués")
    void alert20LogoutBearer() {
        Session s = login();
        assertEquals(200, whoami(s.access(), s.fingerprint()));
        bearerVariants(s.access()).forEach((label, headers) -> {
            assertRevokedNothing(logout.logout(TestSupport.headers(headers)), label);
            assertEquals(200, whoami(s.access(), s.fingerprint()), label + " : jeton d'accès intact");
        });

        assertCleared(logout.logout(TestSupport.headers("Authorization", "Bearer " + s.access(),
                "Origin", IamFixture.ORIGIN)), "jeton valide");
        assertEquals(2, f.revocations.revoked.size(), "jti et famille inscrits");
        assertEquals(401, whoami(s.access(), s.fingerprint()), "jeton d'accès révoqué");
        assertNoToken(refresh(s.refresh()), "famille révoquée par le seul jeton d'accès");

        // Jeton expiré : aucune inscription, et il n'ouvre déjà plus rien.
        Session late = login();
        f.clock.advance(AccessTokenVerifier.MAX_LIFETIME.plus(AccessTokenVerifier.CLOCK_SKEW).plusSeconds(1));
        int before = f.revocations.revoked.size();
        assertCleared(logout.logout(TestSupport.headers("Authorization", "Bearer " + late.access(),
                "Origin", IamFixture.ORIGIN)), "jeton expiré");
        assertEquals(before, f.revocations.revoked.size(), "jeton expiré : rien à inscrire");
        assertEquals(401, whoami(late.access(), late.fingerprint()), "jeton expiré refusé");
    }

    @Test
    @DisplayName("Alerte 21 (OAuthService.revoke, c.authTime(), /oauth/revoke) : mêmes variantes, rien n'est "
            + "révoqué ; jeton valide : famille gardée jusqu'à auth_time + 8 h + 5 min + 30 s, au-delà de la purge")
    void alert21RevokeEndpointFamilyEnd() {
        Session s = login();
        bearerVariants(s.access()).forEach((label, headers) -> {
            assertRevokedNothing(oauth.revoke(TestSupport.form(), TestSupport.headers(headers)), label);
            assertEquals(200, whoami(s.access(), s.fingerprint()), label + " : jeton d'accès intact");
        });

        assertCleared(oauth.revoke(TestSupport.form(), TestSupport.headers("Authorization", "Bearer " + s.access(),
                "Origin", IamFixture.ORIGIN)), "jeton valide");
        assertEquals(2, f.revocations.revoked.size(), "jti et famille inscrits");
        Instant familyEnd = f.revocations.revoked.values().stream().max(Instant::compareTo).orElseThrow();
        Instant authTime = s.loginAt().truncatedTo(ChronoUnit.SECONDS);
        assertFalse(familyEnd.isBefore(authTime.plus(f.settings.refreshMax()).plus(AccessTokenVerifier.MAX_LIFETIME)
                .plus(AccessTokenVerifier.CLOCK_SKEW)), "famille gardée jusqu'à la fin possible de la famille");
        assertEquals(401, whoami(s.access(), s.fingerprint()));
        assertNoToken(refresh(s.refresh()), "famille révoquée");

        // Purge à la dernière seconde de la famille : l'inscription de la famille reste.
        f.clock.set(authTime.plus(f.settings.refreshMax()));
        purge();
        assertEquals(1, f.revocations.revoked.size(), "jti du jeton d'accès purgé, famille gardée");
        assertNoToken(refresh(s.refresh()), "famille toujours révoquée après la purge");
    }

    /** Variantes de l'en-tête {@code Authorization} qui ne désignent aucun jeton d'accès authentique et valide. */
    private Map<String, String[]> bearerVariants(String access) {
        String o = IamFixture.ORIGIN;
        String other = otherIamAccessToken();
        Map<String, String[]> m = new LinkedHashMap<>();
        m.put("Authorization absent", new String[] {"Origin", o});
        m.put("Authorization vide", new String[] {"Authorization", "", "Origin", o});
        m.put("schéma sans jeton", new String[] {"Authorization", "Bearer ", "Origin", o});
        m.put("autre schéma", new String[] {"Authorization", "Basic " + access, "Origin", o});
        m.put("deux espaces", new String[] {"Authorization", "Bearer  " + access, "Origin", o});
        m.put("Authorization en double", new String[] {"Authorization", "Bearer " + access,
                "Authorization", "Bearer " + access, "Origin", o});
        m.put("deux jetons", new String[] {"Authorization", "Bearer " + access + "," + access, "Origin", o});
        m.put("caractère interdit", new String[] {"Authorization", "Bearer " + access + "!", "Origin", o});
        m.put("jeton tronqué", new String[] {"Authorization", "Bearer " + access.substring(0, access.length() - 2),
                "Origin", o});
        m.put("signature modifiée", new String[] {"Authorization", "Bearer " + flipLast(access), "Origin", o});
        m.put("jeton en majuscules", new String[] {"Authorization", "Bearer " + access.toUpperCase(Locale.ROOT),
                "Origin", o});
        m.put("jeton d'une autre clé", new String[] {"Authorization", "Bearer " + other, "Origin", o});
        return m;
    }

    // ----------------------------------------------------------------- alerte 22 : cookie de rafraîchissement

    @Test
    @DisplayName("Alerte 22 (OAuthService.revoke, refreshToken != null, cookie) : cookie absent, vide, en double, "
            + "autre casse, modifié, tronqué, d'un autre client, d'une autre clé : rien n'est révoqué ; cookie "
            + "valide ou expiré : famille révoquée, jeton d'accès de la famille refusé")
    void alert22LogoutRefreshCookie() {
        Session s = login();
        String r = s.refresh();
        String o = IamFixture.ORIGIN;
        Map<String, String[]> cases = new LinkedHashMap<>();
        cases.put("cookie absent", new String[] {"Origin", o});
        cases.put("cookie vide", new String[] {"Cookie", REFRESH + "=", "Origin", o});
        cases.put("cookie en double (un en-tête)", new String[] {"Cookie", REFRESH + "=" + r + "; " + REFRESH + "="
                + r, "Origin", o});
        cases.put("cookie en double (deux en-têtes)", new String[] {"Cookie", REFRESH + "=" + r, "Cookie",
                REFRESH + "=" + r, "Origin", o});
        cases.put("nom en minuscules", new String[] {"Cookie", REFRESH.toLowerCase(Locale.ROOT) + "=" + r,
                "Origin", o});
        cases.put("jeton modifié", new String[] {"Cookie", REFRESH + "=" + flipLast(r), "Origin", o});
        cases.put("jeton tronqué", new String[] {"Cookie", REFRESH + "=" + r.substring(0, r.length() - 3),
                "Origin", o});
        cases.put("jeton en majuscules", new String[] {"Cookie", REFRESH + "=" + r.toUpperCase(Locale.ROOT),
                "Origin", o});
        cases.put("jeton d'un autre client", new String[] {"Cookie", REFRESH + "=" + foreignRefresh("autre-client",
                f.keys), "Origin", o});
        cases.put("jeton d'une autre clé", new String[] {"Cookie", REFRESH + "=" + foreignRefresh(IamFixture.CLIENT_ID,
                new TestSigningKeyProvider(Instant.parse("2026-11-01T00:00:00Z"))), "Origin", o});
        cases.forEach((label, headers) -> assertRevokedNothing(logout.logout(TestSupport.headers(headers)), label));
        assertEquals(200, whoami(s.access(), s.fingerprint()), "session intacte");
        Response rotated = refresh(r);
        assertEquals(200, rotated.getStatus(), "jeton de rafraîchissement intact (ni consommé ni révoqué)");
        String access2 = accessToken(rotated);
        String fgp2 = cookie(rotated, FingerprintCookie.NAME);
        String r2 = cookie(rotated, REFRESH);

        // Cookie valide, sans jeton d'accès : la famille est révoquée, jeton d'accès de la famille compris.
        assertCleared(logout.logout(TestSupport.headers("Cookie", REFRESH + "=" + r2, "Origin", o)), "cookie valide");
        assertEquals(1, f.revocations.revoked.size(), "famille inscrite");
        assertEquals(401, whoami(access2, fgp2), "jeton d'accès de la famille refusé");
        assertNoToken(refresh(r2), "famille révoquée");

        // Cookie expiré (15 min d'inactivité) : authentique, sa famille est quand même révoquée.
        Session idle = login();
        f.clock.advance(f.settings.refreshIdle().plusSeconds(1));
        int before = f.revocations.revoked.size();
        assertCleared(logout.logout(TestSupport.headers("Cookie", REFRESH + "=" + idle.refresh(), "Origin", o)),
                "cookie expiré");
        assertEquals(before + 1, f.revocations.revoked.size(), "famille du jeton expiré inscrite");
    }

    // ----------------------------------------------------------------- rejeu des codes

    @Test
    @DisplayName("Code : variantes non déchiffrables jamais consommées ni acceptées ; un seul échange ; rejeu avec "
            + "les mêmes paramètres ou d'autres : refus, famille révoquée")
    void codeUsedOnce() {
        String v = verifier();
        String code = freshCode(v);
        Map<String, Function<String, MultivaluedMap<String, String>>> undecryptable = new LinkedHashMap<>();
        undecryptable.put("code absent", c -> exchangeForm(null, v, IamFixture.CLIENT_ID, IamFixture.REDIRECT));
        undecryptable.put("code vide", c -> exchangeForm("", v, IamFixture.CLIENT_ID, IamFixture.REDIRECT));
        undecryptable.put("code modifié", c -> exchangeForm(flipLast(c), v, IamFixture.CLIENT_ID,
                IamFixture.REDIRECT));
        undecryptable.put("code tronqué", c -> exchangeForm(c.substring(0, c.length() - 3), v, IamFixture.CLIENT_ID,
                IamFixture.REDIRECT));
        undecryptable.put("autre client", c -> exchangeForm(c, v, "autre-client", IamFixture.REDIRECT));
        undecryptable.put("client absent", c -> exchangeForm(c, v, null, IamFixture.REDIRECT));
        undecryptable.put("autre redirect_uri enregistrée", c -> exchangeForm(c, v, IamFixture.CLIENT_ID,
                "https://www.medimage.test/autre"));
        undecryptable.put("redirect_uri absente", c -> exchangeForm(c, v, IamFixture.CLIENT_ID, null));
        undecryptable.put("code en double", c -> {
            MultivaluedMap<String, String> m = exchangeForm(c, v, IamFixture.CLIENT_ID, IamFixture.REDIRECT);
            m.add("code", c);
            return m;
        });
        undecryptable.forEach((label, form) -> {
            assertNoToken(oauth.token(form.apply(code), TestSupport.headers()), label);
            assertTrue(f.revocations.used.isEmpty(), label + " : code non consommé");
            assertTrue(f.revocations.revoked.isEmpty(), label + " : rien de révoqué");
        });

        Response first = exchange(code, v);
        String access = accessToken(first);
        String fgp = cookie(first, FingerprintCookie.NAME);
        String r1 = cookie(first, REFRESH);
        assertEquals(1, f.revocations.used.size(), "code consommé une fois");
        undecryptable.forEach((label, form) ->
                assertNoToken(oauth.token(form.apply(code), TestSupport.headers()), "après échange, " + label));
        assertEquals(200, whoami(access, fgp), "variantes sans effet sur la famille");

        assertNoToken(exchange(code, verifier()), "rejeu, autre code_verifier");
        assertEquals(401, whoami(access, fgp), "rejeu : famille révoquée");
        assertNoToken(refresh(r1), "rejeu : jeton de rafraîchissement de la famille refusé");
        assertNoToken(exchange(code, v), "rejeu, mêmes paramètres");
    }

    @Test
    @DisplayName("Code rejoué après la purge de son jti (expiration + 1 min) : refusé et famille révoquée "
            + "(faille corrigée : la famille restait valide)")
    void codeReplayAfterPurge() {
        String v = verifier();
        String code = freshCode(v);
        Response first = exchange(code, v);
        String access = accessToken(first);
        String fgp = cookie(first, FingerprintCookie.NAME);
        String r1 = cookie(first, REFRESH);

        f.clock.advance(Duration.ofMinutes(2).plusSeconds(1)); // code expiré depuis plus d'une minute
        purge();
        assertTrue(f.revocations.used.isEmpty(), "jti du code purgé");
        assertEquals(200, whoami(access, fgp), "jeton d'accès encore valide avant le rejeu");

        assertNoToken(exchange(code, v), "rejeu après purge");
        assertEquals(401, whoami(access, fgp), "famille révoquée malgré la purge");
        assertNoToken(refresh(r1), "jeton de rafraîchissement de la famille refusé");
        assertNoToken(exchange(code, v), "second rejeu");
    }

    @Test
    @DisplayName("Code authentique refusé au premier essai (code_verifier faux, absent, expiré) : consommé, famille "
            + "révoquée ; le bon code_verifier ensuite : aucun jeton")
    void rejectedCodeRevokesFamily() {
        Map<String, String> cases = new LinkedHashMap<>();
        cases.put("code_verifier faux", verifier());
        cases.put("code_verifier absent", null);
        cases.put("code expiré", "expire");
        cases.forEach((label, attempt) -> {
            String v = verifier();
            String code = freshCode(v);
            int revoked = f.revocations.revoked.size();
            if ("expire".equals(attempt)) {
                f.clock.advance(Duration.ofSeconds(61));
                assertNoToken(exchange(code, v), label);
            } else {
                assertNoToken(exchange(code, attempt), label);
            }
            assertEquals(revoked + 1, f.revocations.revoked.size(), label + " : famille inscrite");
            assertNoToken(exchange(code, v), label + ", puis bon code_verifier");
        });
    }

    // ----------------------------------------------------------------- rejeu des jetons de rafraîchissement

    @Test
    @DisplayName("Rafraîchissement : variantes sans effet ; un seul usage ; réutilisation (même client ou autre) : "
            + "famille révoquée, dernier jeton d'accès refusé")
    void refreshUsedOnce() {
        Session s = login();
        String r1 = s.refresh();
        Map<String, Response> cases = new LinkedHashMap<>();
        cases.put("cookie absent", refreshWith(null, IamFixture.CLIENT_ID));
        cases.put("cookie vide", refreshWith(REFRESH + "=", IamFixture.CLIENT_ID));
        cases.put("cookie en double", refreshWith(REFRESH + "=" + r1 + "; " + REFRESH + "=" + r1,
                IamFixture.CLIENT_ID));
        cases.put("jeton modifié", refreshWith(REFRESH + "=" + flipLast(r1), IamFixture.CLIENT_ID));
        cases.put("jeton d'un autre client", refreshWith(REFRESH + "=" + foreignRefresh("autre-client", f.keys),
                IamFixture.CLIENT_ID));
        cases.forEach((label, r) -> {
            assertNoToken(r, label);
            assertEquals(1, f.revocations.used.size(), label + " : seul le code est consommé");
        });

        Response rotated = refresh(r1);
        String access2 = accessToken(rotated);
        String fgp2 = cookie(rotated, FingerprintCookie.NAME);
        String r2 = cookie(rotated, REFRESH);
        assertEquals(200, whoami(access2, fgp2));
        assertNoToken(refreshWith(REFRESH + "=" + r1, "autre-client"), "réutilisation, autre client");
        assertEquals(401, whoami(access2, fgp2), "famille révoquée");
        assertNoToken(refresh(r2), "dernier jeton de rafraîchissement refusé");
        assertNoToken(refresh(r1), "réutilisation, même client");
    }

    @Test
    @DisplayName("Rafraîchissement réutilisé après la purge de son jti : refusé et famille révoquée (rotation "
            + "continue entre-temps)")
    void refreshReplayAfterPurge() {
        Session s = login();
        String r1 = s.refresh();
        Response rotated = refresh(r1);
        String current = cookie(rotated, REFRESH);
        String access = accessToken(rotated);
        String fgp = cookie(rotated, FingerprintCookie.NAME);
        for (int i = 0; i < 2; i++) {
            f.clock.advance(Duration.ofMinutes(14));
            Response next = refresh(current);
            current = cookie(next, REFRESH);
            access = accessToken(next);
            fgp = cookie(next, FingerprintCookie.NAME);
        }
        int consumed = f.revocations.used.size();
        purge();
        assertTrue(f.revocations.used.size() < consumed, "jti du premier jeton (expiré depuis plus d'une minute) purgé");
        assertEquals(200, whoami(access, fgp));

        assertNoToken(refresh(r1), "premier jeton rejoué après purge");
        assertEquals(401, whoami(access, fgp), "famille révoquée, jeton d'accès le plus récent refusé");
        assertNoToken(refresh(current), "jeton de rafraîchissement le plus récent refusé");
    }

    // ----------------------------------------------------------------- outils

    private static String freshIp() {
        int n = IP.getAndIncrement();
        return "100.65." + ((n >> 8) & 0xff) + "." + (n & 0xff);
    }

    private static String verifier() {
        byte[] b = new byte[32];
        new SecureRandom().nextBytes(b);
        return Base64Url.encode(b);
    }

    /** Dernier caractère remplacé : même longueur, même alphabet, authentification en échec. */
    private static String flipLast(String token) {
        char last = token.charAt(token.length() - 1);
        return token.substring(0, token.length() - 1) + (last == 'A' ? 'B' : 'A');
    }

    /** Code neuf pour alice (pas TOTP suivant à chaque appel). */
    private String freshCode(String verifier) {
        f.clock.advance(Duration.ofSeconds(30));
        Response r = oauth.authorize(TestSupport.form("response_type", "code", "client_id", IamFixture.CLIENT_ID,
                "redirect_uri", IamFixture.REDIRECT, "state", "etat-" + UUID.randomUUID(), "code_challenge",
                Pkce.challengeOf(verifier), "code_challenge_method", "S256", "tenant", alice.tenant().toString(),
                "username", alice.login(), "password", alice.passwordText(), "totp", f.totpNow(alice)),
                TestSupport.connection(freshIp()));
        assertEquals(303, r.getStatus(), "redirection attendue");
        Matcher m = CODE.matcher(URI.create(r.getHeaderString("Location")).getRawQuery());
        assertTrue(m.find());
        return m.group(1);
    }

    private Session login() {
        String v = verifier();
        String code = freshCode(v);
        Instant loginAt = f.clock.instant();
        Response r = exchange(code, v);
        return new Session(accessToken(r), cookie(r, FingerprintCookie.NAME), cookie(r, REFRESH), loginAt);
    }

    private static MultivaluedMap<String, String> exchangeForm(String code, String verifier, String clientId,
                                                               String redirectUri) {
        return TestSupport.form("grant_type", "authorization_code", "client_id", clientId, "code", code,
                "redirect_uri", redirectUri, "code_verifier", verifier);
    }

    private Response exchange(String code, String verifier) {
        return oauth.token(exchangeForm(code, verifier, IamFixture.CLIENT_ID, IamFixture.REDIRECT),
                TestSupport.headers());
    }

    private Response refresh(String refreshToken) {
        return refreshWith(REFRESH + "=" + refreshToken, IamFixture.CLIENT_ID);
    }

    private Response refreshWith(String cookieHeader, String clientId) {
        String[] headers = cookieHeader == null ? new String[] {"Origin", IamFixture.ORIGIN}
                : new String[] {"Cookie", cookieHeader, "Origin", IamFixture.ORIGIN};
        return oauth.token(TestSupport.form("grant_type", "refresh_token", "client_id", clientId),
                TestSupport.headers(headers));
    }

    /** Jeton de rafraîchissement bien formé, mais scellé pour un autre client ou avec une autre clé. */
    private String foreignRefresh(String client, TestSigningKeyProvider keys) {
        Instant now = f.clock.instant().truncatedTo(ChronoUnit.SECONDS);
        return new PasetoGrantTokens(keys, client, f.clock, f.random).sealRefresh(new GrantTokens.Refresh(Tenant.DEFAULT,
                alice.id(), client, "famille-etrangere-0001", "jti-etranger-000000001", now, List.of("pwd", "otp"),
                now, now.plus(Duration.ofMinutes(15))));
    }

    /** Jeton d'accès bien formé émis par une autre instance d'iam (autres clés). */
    private String otherIamAccessToken() {
        IamFixture other = new IamFixture();
        IamFixture.TestAccount bob = other.createAccount("clinicien-h2", List.of(Roles.CLINICIEN));
        other.clock.set(f.clock.instant());
        OAuthResource o = new OAuthResource(other.components, other.clock);
        String v = verifier();
        Response r = o.authorize(TestSupport.form("response_type", "code", "client_id", IamFixture.CLIENT_ID,
                "redirect_uri", IamFixture.REDIRECT, "state", "etat-" + UUID.randomUUID(), "code_challenge",
                Pkce.challengeOf(v), "code_challenge_method", "S256", "tenant", bob.tenant().toString(), "username",
                bob.login(), "password", bob.passwordText(), "totp", other.totpNow(bob)),
                TestSupport.connection(freshIp()));
        Matcher m = CODE.matcher(URI.create(r.getHeaderString("Location")).getRawQuery());
        assertTrue(m.find());
        return accessToken(o.token(exchangeForm(m.group(1), v, IamFixture.CLIENT_ID, IamFixture.REDIRECT),
                TestSupport.headers()));
    }

    /** Purge de la liste partagée, comme {@code iam_purge_expired} : entrées expirées depuis plus d'une minute. */
    private void purge() {
        Instant limit = f.clock.instant().minus(Duration.ofMinutes(1));
        f.revocations.used.values().removeIf(exp -> exp.isBefore(limit));
        f.revocations.revoked.values().removeIf(exp -> exp.isBefore(limit));
    }

    /** RFC 7009 : réponse 200 identique, cookies effacés. */
    private static void assertCleared(Response r, String label) {
        assertEquals(200, r.getStatus(), label);
        assertEquals("{}", r.getEntity(), label);
        NewCookie c = r.getCookies().get(REFRESH);
        assertNotNull(c, label + " : cookie effacé");
        assertEquals("", c.getValue(), label);
    }

    /** Variante sans jeton authentique : même réponse, aucune inscription dans la liste partagée. */
    private void assertRevokedNothing(Response r, String label) {
        assertCleared(r, label);
        assertTrue(f.revocations.revoked.isEmpty(), label + " : rien de révoqué");
    }

    /** Aucun jeton : ni 200, ni jeton d'accès, ni cookie. */
    private static void assertNoToken(Response r, String label) {
        assertNotEquals(200, r.getStatus(), label);
        assertFalse(String.valueOf(r.getEntity()).contains("access_token"), label);
        assertTrue(r.getCookies().isEmpty(), label + " : aucun cookie");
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
        f.apiFilter().filter(r.context());
        return r.whoamiStatus();
    }
}
