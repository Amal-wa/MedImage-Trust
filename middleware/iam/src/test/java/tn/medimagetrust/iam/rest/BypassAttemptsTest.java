package tn.medimagetrust.iam.rest;

import jakarta.ws.rs.core.MultivaluedHashMap;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.NewCookie;
import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.common.audit.AuditEventType;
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
import java.util.Locale;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Tentatives de contournement de {@code /oauth/authorize} et {@code /oauth/token}, une méthode par alerte CodeQL
 * {@code java/user-controlled-bypass} de la PR (verdicts dans {@code docs/revue-coherence.md}) : paramètre absent,
 * vide, en double, casse ou espaces modifiés, compte inconnu ou en attente, second facteur absent. Aucune ne doit
 * obtenir de code ni de jeton. Quand la connexion est vérifiée, Argon2id est calculé une fois ; une requête OAuth
 * invalide ne consomme pas le second facteur (la même saisie, valide, aboutit ensuite).
 */
@Tag("SEC02")
@DisplayName("Contournements OAuth : aucun code ni jeton sans mot de passe, TOTP, client, redirect_uri et PKCE valides")
class BypassAttemptsTest {

    private static final AtomicInteger IP = new AtomicInteger(1);
    private static final Pattern CODE = Pattern.compile("(?:^|&)code=([^&]+)");
    /** Forme du {@code state} acceptée par iam (OAuthService). */
    private static final Pattern WELL_FORMED_STATE = Pattern.compile("[A-Za-z0-9._~-]{16,128}");

    private IamFixture f;
    private OAuthResource oauth;
    private IamFixture.TestAccount alice;

    @BeforeEach
    void setUp() {
        f = new IamFixture();
        oauth = new OAuthResource(f.components, f.clock);
        alice = f.createAccount("clinicien-h1", List.of(Roles.CLINICIEN));
    }

    // ----------------------------------------------------------------- outils

    private static String freshIp() {
        int n = IP.getAndIncrement();
        return "100.64." + ((n >> 8) & 0xff) + "." + (n & 0xff);
    }

    private static String verifier() {
        byte[] b = new byte[32];
        new SecureRandom().nextBytes(b);
        return Base64Url.encode(b);
    }

    /** Formulaire valide de {@code /oauth/authorize} pour le compte donné (paires dans l'ordre). */
    private List<String[]> validAuthorize(IamFixture.TestAccount a, String verifier) {
        List<String[]> l = new ArrayList<>();
        l.add(new String[] {"response_type", "code"});
        l.add(new String[] {"client_id", IamFixture.CLIENT_ID});
        l.add(new String[] {"redirect_uri", IamFixture.REDIRECT});
        l.add(new String[] {"state", "etat-" + UUID.randomUUID()});
        l.add(new String[] {"code_challenge", Pkce.challengeOf(verifier)});
        l.add(new String[] {"code_challenge_method", "S256"});
        l.add(new String[] {"tenant", a.tenant().toString()});
        l.add(new String[] {"username", a.login()});
        l.add(new String[] {"password", a.passwordText()});
        l.add(new String[] {"totp", f.totpNow(a)});
        return l;
    }

    private static List<String[]> without(List<String[]> pairs, String name) {
        List<String[]> l = new ArrayList<>();
        for (String[] p : pairs) {
            if (!p[0].equals(name)) {
                l.add(p);
            }
        }
        return l;
    }

    private static List<String[]> with(List<String[]> pairs, String name, String value) {
        List<String[]> l = without(pairs, name);
        l.add(new String[] {name, value});
        return l;
    }

    private static List<String[]> twice(List<String[]> pairs, String name, String second) {
        List<String[]> l = new ArrayList<>(pairs);
        l.add(new String[] {name, second});
        return l;
    }

    private static MultivaluedMap<String, String> form(List<String[]> pairs) {
        MultivaluedMap<String, String> m = new MultivaluedHashMap<>();
        for (String[] p : pairs) {
            m.add(p[0], p[1]);
        }
        return m;
    }

    private static String valueOf(List<String[]> pairs, String name) {
        for (String[] p : pairs) {
            if (p[0].equals(name)) {
                return p[1];
            }
        }
        return null;
    }

    private Response authorize(List<String[]> pairs) {
        return oauth.authorize(form(pairs), TestSupport.connection(freshIp()));
    }

    private long successes() {
        return f.audit.events.stream().filter(e -> e.type() == AuditEventType.LOGIN_SUCCESS).count();
    }

    /**
     * Aucun code : ni code dans une redirection (une redirection n'est permise que vers la {@code redirect_uri}
     * enregistrée, avec {@code error}), ni code stocké, ni connexion réussie journalisée.
     */
    private void assertNoCode(Response r, int codesBefore, long successesBefore, String label) {
        if (r.getStatus() == 303) {
            assertNotNull(TestSupport.authorizeError(r), label);
        } else {
            assertNull(r.getHeaderString("Location"), label);
        }
        assertEquals(codesBefore, f.store.authCodeCount(), label + " : aucun code stocké");
        assertEquals(successesBefore, successes(), label + " : aucune connexion réussie");
    }

    /** Tentative dont la connexion est vérifiée : refus sans code, exactement un Argon2id. */
    private void assertRefusedWithOneArgon2id(List<String[]> pairs, String label) {
        int codes = f.store.authCodeCount();
        long ok = successes();
        long before = f.hasher.computations();
        Response r = authorize(pairs);
        assertNoCode(r, codes, ok, label);
        assertEquals(before + 1, f.hasher.computations(), label + " : un Argon2id");
    }

    /** Paramètre en double : refus avant toute vérification (requête invalide), sans code ni Argon2id. */
    private void assertDuplicateRefused(List<String[]> pairs, String label) {
        int codes = f.store.authCodeCount();
        long ok = successes();
        long before = f.hasher.computations();
        Response r = authorize(pairs);
        assertEquals(400, r.getStatus(), label);
        assertEquals("{\"error\":\"invalid_request\"}", r.getEntity(), label);
        assertNoCode(r, codes, ok, label);
        assertEquals(before, f.hasher.computations(), label);
    }

    /**
     * Requête OAuth invalide avec le bon mot de passe et le bon TOTP : invalid_request, connexion vérifiée. Client ou
     * {@code redirect_uri} non enregistrés ({@code redirected} faux) : erreur JSON, jamais de redirection. Sinon :
     * redirection vers la {@code redirect_uri} enregistrée avec {@code error=invalid_request}, et le {@code state}
     * reçu seulement s'il est bien formé.
     */
    private void assertInvalidRequest(List<String[]> pairs, String label, boolean redirected) {
        long invalid = f.audit.events.stream().filter(e -> e.type() == AuditEventType.LOGIN_REFUSED && "bad_request".equals(e.reason())).count();
        int codes = f.store.authCodeCount();
        long ok = successes();
        long before = f.hasher.computations();
        Response r = authorize(pairs);
        if (redirected) {
            assertEquals("invalid_request", TestSupport.authorizeError(r), label);
            String sent = valueOf(pairs, "state");
            String expected = sent != null && WELL_FORMED_STATE.matcher(sent).matches() ? sent : null;
            assertEquals(expected, TestSupport.locationParam(r, "state"), label + " : state");
        } else {
            assertEquals(400, r.getStatus(), label);
            assertEquals("{\"error\":\"invalid_request\"}", r.getEntity(), label);
            assertNull(r.getHeaderString("Location"), label + " : aucune redirection");
        }
        assertNoCode(r, codes, ok, label);
        assertEquals(before + 1, f.hasher.computations(), label + " : connexion vérifiée, un Argon2id");
        assertEquals(invalid + 1, f.audit.events.stream().filter(e -> e.type() == AuditEventType.LOGIN_REFUSED && "bad_request".equals(e.reason())).count(),
                label + " : échec journalisé");
    }

    private static String code(Response r) {
        assertEquals(303, r.getStatus(), "redirection attendue");
        Matcher m = CODE.matcher(URI.create(r.getHeaderString("Location")).getRawQuery());
        assertTrue(m.find());
        return m.group(1);
    }

    /** Code neuf pour alice (pas TOTP suivant à chaque appel). */
    private String freshCode(String verifier) {
        f.clock.advance(Duration.ofSeconds(30));
        return code(authorize(validAuthorize(alice, verifier)));
    }

    private static List<String[]> exchangeForm(String code, String verifier) {
        List<String[]> l = new ArrayList<>();
        l.add(new String[] {"grant_type", "authorization_code"});
        l.add(new String[] {"client_id", IamFixture.CLIENT_ID});
        l.add(new String[] {"code", code});
        l.add(new String[] {"redirect_uri", IamFixture.REDIRECT});
        l.add(new String[] {"code_verifier", verifier});
        return l;
    }

    private Response token(List<String[]> pairs) {
        return oauth.token(form(pairs), TestSupport.headers());
    }

    /** Aucun jeton : ni 200, ni jeton d'accès, ni jeton de rafraîchissement stocké. */
    private void assertNoToken(Response r, int refreshBefore, String label) {
        assertNotEquals(200, r.getStatus(), label);
        assertFalse(String.valueOf(r.getEntity()).contains("access_token"), label);
        assertTrue(r.getCookies().isEmpty(), label + " : aucun cookie");
        assertEquals(refreshBefore, f.store.refreshTokenCount(), label + " : aucun jeton de rafraîchissement");
    }

    // ----------------------------------------------------------------- /oauth/authorize

    @Test
    @DisplayName("Alerte 8 (LoginService, recherche du compte) : identifiant absent, vide, en double, autre casse, "
            + "espaces, caractère nul, compte inconnu, avec le bon mot de passe et le bon TOTP : aucun code")
    void alert8LoginVariants() {
        List<String[]> valid = validAuthorize(alice, verifier());
        Map<String, List<String[]>> cases = new LinkedHashMap<>();
        cases.put("identifiant absent", without(valid, "username"));
        cases.put("identifiant vide", with(valid, "username", ""));
        cases.put("identifiant en majuscules", with(valid, "username", alice.login().toUpperCase(Locale.ROOT)));
        cases.put("espace en tête", with(valid, "username", " " + alice.login()));
        cases.put("espace en fin", with(valid, "username", alice.login() + " "));
        cases.put("caractère nul", with(valid, "username", alice.login() + "\u0000"));
        cases.put("compte inconnu", with(valid, "username", "compte-inconnu"));
        cases.forEach((label, pairs) -> assertRefusedWithOneArgon2id(pairs, label));
        assertDuplicateRefused(twice(valid, "username", alice.login()), "identifiant en double (même valeur)");
        assertDuplicateRefused(twice(valid, "username", "autre-compte"), "identifiant en double (autre valeur)");
        assertEquals(303, authorize(valid).getStatus(), "TOTP non consommé : la même saisie, valide, aboutit");
    }

    @Test
    @DisplayName("Alerte 9 (OAuthService, client et redirect_uri) : client_id ou redirect_uri absent, vide, en double, "
            + "autre casse ou autre valeur, avec le bon mot de passe et le bon TOTP : invalid_request en JSON, jamais "
            + "de redirection, aucun code")
    void alert9ClientAndRedirectVariants() {
        List<String[]> valid = validAuthorize(alice, verifier());
        Map<String, List<String[]>> cases = new LinkedHashMap<>();
        cases.put("client_id absent", without(valid, "client_id"));
        cases.put("client_id vide", with(valid, "client_id", ""));
        cases.put("client_id en majuscules", with(valid, "client_id", IamFixture.CLIENT_ID.toUpperCase(Locale.ROOT)));
        cases.put("client_id avec espace", with(valid, "client_id", IamFixture.CLIENT_ID + " "));
        cases.put("autre client_id", with(valid, "client_id", "autre-client"));
        cases.put("redirect_uri absente", without(valid, "redirect_uri"));
        cases.put("redirect_uri vide", with(valid, "redirect_uri", ""));
        cases.put("redirect_uri avec / final", with(valid, "redirect_uri", IamFixture.REDIRECT + "/"));
        cases.put("redirect_uri en majuscules",
                with(valid, "redirect_uri", IamFixture.REDIRECT.toUpperCase(Locale.ROOT)));
        cases.put("redirect_uri avec requête", with(valid, "redirect_uri", IamFixture.REDIRECT + "?x=1"));
        cases.put("redirect_uri étrangère", with(valid, "redirect_uri", "https://evil.example/connexion/retour"));
        cases.forEach((label, pairs) -> assertInvalidRequest(pairs, label, false));
        assertDuplicateRefused(twice(valid, "client_id", IamFixture.CLIENT_ID), "client_id en double");
        assertDuplicateRefused(twice(valid, "redirect_uri", "https://evil.example/"), "redirect_uri en double");
        assertEquals(303, authorize(valid).getStatus(), "TOTP non consommé : la même saisie, valide, aboutit");
    }

    @Test
    @DisplayName("Alerte 10 (OAuthService, response_type, PKCE et state) : absent, vide, en double, autre casse, plain "
            + "ou trop court, avec le bon mot de passe et le bon TOTP : invalid_request renvoyé à la redirect_uri "
            + "enregistrée, aucun code")
    void alert10PkceAndStateVariants() {
        String v = verifier();
        List<String[]> valid = validAuthorize(alice, v);
        String challenge = Pkce.challengeOf(v);
        Map<String, List<String[]>> cases = new LinkedHashMap<>();
        cases.put("response_type absent", without(valid, "response_type"));
        cases.put("response_type vide", with(valid, "response_type", ""));
        cases.put("response_type en majuscules", with(valid, "response_type", "CODE"));
        cases.put("response_type token", with(valid, "response_type", "token"));
        cases.put("méthode absente", without(valid, "code_challenge_method"));
        cases.put("méthode vide", with(valid, "code_challenge_method", ""));
        cases.put("méthode en minuscules", with(valid, "code_challenge_method", "s256"));
        cases.put("méthode plain", with(valid, "code_challenge_method", "plain"));
        cases.put("challenge absent", without(valid, "code_challenge"));
        cases.put("challenge vide", with(valid, "code_challenge", ""));
        cases.put("challenge tronqué", with(valid, "code_challenge", challenge.substring(1)));
        cases.put("challenge allongé", with(valid, "code_challenge", challenge + "A"));
        cases.put("state absent", without(valid, "state"));
        cases.put("state vide", with(valid, "state", ""));
        cases.put("state trop court", with(valid, "state", "court"));
        cases.forEach((label, pairs) -> assertInvalidRequest(pairs, label, true));
        assertDuplicateRefused(twice(valid, "response_type", "code"), "response_type en double");
        assertDuplicateRefused(twice(valid, "code_challenge_method", "plain"), "méthode en double");
        assertDuplicateRefused(twice(valid, "code_challenge", challenge), "challenge en double");
        assertDuplicateRefused(twice(valid, "state", "etat-" + UUID.randomUUID()), "state en double");
        assertEquals(303, authorize(valid).getStatus(), "TOTP non consommé : la même saisie, valide, aboutit");
    }

    @Test
    @DisplayName("Alerte 11 (OAuthService, émission du code) : mot de passe absent, vide, faux, en double ou trop "
            + "long, avec le bon TOTP : aucun code")
    void alert11PasswordVariants() {
        List<String[]> valid = validAuthorize(alice, verifier());
        int codes = f.store.authCodeCount();
        long ok = successes();
        Map<String, List<String[]>> cases = new LinkedHashMap<>();
        cases.put("mot de passe absent", without(valid, "password"));
        cases.put("mot de passe vide", with(valid, "password", ""));
        cases.put("mot de passe faux", with(valid, "password", f.randomPasswordText()));
        cases.put("mot de passe en majuscules", with(valid, "password", alice.passwordText().toUpperCase(Locale.ROOT)));
        cases.put("mot de passe de 130 caractères", with(valid, "password", "x".repeat(130)));
        cases.put("mot de passe en double", twice(valid, "password", alice.passwordText()));
        cases.forEach((label, pairs) -> assertNoCode(authorize(pairs), codes, ok, label));
    }

    @Test
    @DisplayName("Alerte 12 (OAuthService, connexion accordée) : TOTP absent, vide, faux, en double, code de secours "
            + "vide ou faux, compte inconnu, compte en attente : aucun code")
    void alert12SecondFactorVariants() {
        List<String[]> valid = validAuthorize(alice, verifier());
        int codes = f.store.authCodeCount();
        long ok = successes();
        Map<String, List<String[]>> cases = new LinkedHashMap<>();
        cases.put("TOTP absent", without(valid, "totp"));
        cases.put("TOTP vide", with(valid, "totp", ""));
        cases.put("TOTP faux", with(valid, "totp", "000000".equals(f.totpNow(alice)) ? "111111" : "000000"));
        cases.put("TOTP avec espace", with(valid, "totp", f.totpNow(alice) + " "));
        cases.put("TOTP en double", twice(valid, "totp", f.totpNow(alice)));
        cases.put("TOTP absent, code de secours vide", with(without(valid, "totp"), "recovery_code", ""));
        cases.put("TOTP absent, code de secours faux", with(without(valid, "totp"), "recovery_code", "ABCDE-FGHJK"));
        cases.put("compte inconnu", with(valid, "username", "compte-inconnu"));
        cases.forEach((label, pairs) -> assertNoCode(authorize(pairs), codes, ok, label));

        // Compte en attente (ralentissement) : bon mot de passe et bon TOTP refusés.
        IamFixture.TestAccount bob = f.createAccount("specialiste-h1", List.of(Roles.SPECIALISTE));
        List<String[]> bobValid = validAuthorize(bob, verifier());
        for (int i = 0; i < 5; i++) {
            authorize(with(bobValid, "password", f.randomPasswordText()));
        }
        assertNoCode(authorize(bobValid), codes, ok, "compte en attente");
    }

    // ----------------------------------------------------------------- /oauth/token

    @Test
    @DisplayName("Alerte 13 (OAuthService, consommation du code) : code absent, vide, autre casse, allongé, en "
            + "double : aucun jeton ; le vrai code reste utilisable par le client légitime")
    void alert13CodeVariants() {
        String v = verifier();
        String code = freshCode(v);
        List<String[]> valid = exchangeForm(code, v);
        int refresh = f.store.refreshTokenCount();
        Map<String, List<String[]>> cases = new LinkedHashMap<>();
        cases.put("code absent", without(valid, "code"));
        cases.put("code vide", with(valid, "code", ""));
        cases.put("code en majuscules", with(valid, "code", code.toUpperCase(Locale.ROOT)));
        cases.put("code allongé", with(valid, "code", code + "A"));
        cases.put("code en double", twice(valid, "code", code));
        cases.put("grant_type absent", without(valid, "grant_type"));
        cases.put("grant_type vide", with(valid, "grant_type", ""));
        cases.put("grant_type en majuscules", with(valid, "grant_type", "AUTHORIZATION_CODE"));
        cases.put("grant_type password", with(valid, "grant_type", "password"));
        cases.put("grant_type en double", twice(valid, "grant_type", "refresh_token"));
        cases.forEach((label, pairs) -> assertNoToken(token(pairs), refresh, label));
        assertEquals(200, token(valid).getStatus(), "le code n'a pas été consommé par ces essais");
    }

    @Test
    @DisplayName("Alerte 14 (OAuthService, jetons après échange) : code_verifier absent, vide, faux, d'un autre code, "
            + "en double : aucun jeton ; un code bien formé essayé est consommé")
    void alert14VerifierVariants() {
        Map<String, java.util.function.Function<String, String>> cases = new LinkedHashMap<>();
        cases.put("verifier absent", x -> null);
        cases.put("verifier vide", x -> "");
        cases.put("verifier faux", x -> verifier());
        cases.put("verifier en majuscules", x -> x.toUpperCase(Locale.ROOT));
        cases.put("verifier tronqué", x -> x.substring(1));
        cases.forEach((label, mutate) -> {
            String v = verifier();
            String code = freshCode(v);
            int refresh = f.store.refreshTokenCount();
            String bad = mutate.apply(v);
            List<String[]> pairs = bad == null ? without(exchangeForm(code, v), "code_verifier")
                    : with(exchangeForm(code, v), "code_verifier", bad);
            assertNoToken(token(pairs), refresh, label);
            assertNoToken(token(exchangeForm(code, v)), refresh, label + " : code consommé par l'essai");
        });
        String v = verifier();
        String code = freshCode(v);
        int refresh = f.store.refreshTokenCount();
        assertNoToken(token(twice(exchangeForm(code, v), "code_verifier", v)), refresh, "verifier en double");
    }

    @Test
    @DisplayName("Alerte 15 (OAuthService, fin de famille) : redirect_uri ou client_id absent, vide, autre ; code "
            + "expiré : aucun jeton")
    void alert15RedirectClientAndExpiry() {
        Map<String, java.util.function.UnaryOperator<List<String[]>>> cases = new LinkedHashMap<>();
        cases.put("redirect_uri absente", l -> without(l, "redirect_uri"));
        cases.put("redirect_uri vide", l -> with(l, "redirect_uri", ""));
        cases.put("redirect_uri avec / final", l -> with(l, "redirect_uri", IamFixture.REDIRECT + "/"));
        cases.put("client_id absent", l -> without(l, "client_id"));
        cases.put("client_id vide", l -> with(l, "client_id", ""));
        cases.put("client_id en majuscules", l -> with(l, "client_id", IamFixture.CLIENT_ID.toUpperCase(Locale.ROOT)));
        cases.put("client_id en double", l -> twice(l, "client_id", IamFixture.CLIENT_ID));
        cases.forEach((label, mutate) -> {
            String v = verifier();
            String code = freshCode(v);
            int refresh = f.store.refreshTokenCount();
            assertNoToken(token(mutate.apply(exchangeForm(code, v))), refresh, label);
        });
        String v = verifier();
        String code = freshCode(v);
        f.clock.advance(Duration.ofSeconds(61));
        int refresh = f.store.refreshTokenCount();
        assertNoToken(token(exchangeForm(code, v)), refresh, "code expiré");
    }

    @Test
    @DisplayName("Alerte 16 (OAuthService, rafraîchissement) : cookie absent, vide, modifié, en double, jeton dans le "
            + "corps, client absent ou autre : aucun jeton ; jeton présenté avec un autre client : famille révoquée")
    void alert16RefreshVariants() {
        String v = verifier();
        Response issued = token(exchangeForm(freshCode(v), v));
        assertEquals(200, issued.getStatus());
        NewCookie cookie = issued.getCookies().get(HttpSupport.REFRESH_COOKIE);
        String r1 = cookie.getValue();
        String name = HttpSupport.REFRESH_COOKIE;
        int refresh = f.store.refreshTokenCount();
        Map<String, Response> cases = new LinkedHashMap<>();
        cases.put("cookie absent", refresh(null, IamFixture.CLIENT_ID));
        cases.put("cookie vide", refresh(name + "=", IamFixture.CLIENT_ID));
        cases.put("cookie modifié", refresh(name + "=" + r1.substring(1) + "A", IamFixture.CLIENT_ID));
        cases.put("cookie en majuscules", refresh(name + "=" + r1.toUpperCase(Locale.ROOT), IamFixture.CLIENT_ID));
        cases.put("cookie en double", refresh(name + "=" + r1 + "; " + name + "=" + r1, IamFixture.CLIENT_ID));
        cases.put("jeton dans le corps", oauth.token(form(List.of(new String[] {"grant_type", "refresh_token"},
                new String[] {"client_id", IamFixture.CLIENT_ID}, new String[] {"refresh_token", r1})),
                TestSupport.headers("Cookie", name + "=" + r1, "Origin", IamFixture.ORIGIN)));
        cases.forEach((label, r) -> assertNoToken(r, refresh, label));
        // Le jeton n'a pas été touché par ces essais : le client légitime l'échange (rotation).
        Response rotated = refresh(name + "=" + r1, IamFixture.CLIENT_ID);
        assertEquals(200, rotated.getStatus());
        String r2 = rotated.getCookies().get(name).getValue();
        int after = f.store.refreshTokenCount();
        assertNoToken(refresh(name + "=" + r2, null), after, "client_id absent");
        // client_id absent : le jeton bien formé a été utilisé et sa famille révoquée.
        assertNoToken(refresh(name + "=" + r2, IamFixture.CLIENT_ID), after, "famille révoquée après l'essai");

        String v2 = verifier();
        f.clock.advance(Duration.ofSeconds(30));
        Response second = token(exchangeForm(freshCode(v2), v2));
        String r3 = second.getCookies().get(name).getValue();
        int count = f.store.refreshTokenCount();
        assertNoToken(refresh(name + "=" + r3, "autre-client"), count, "autre client_id");
        assertNoToken(refresh(name + "=" + r3, IamFixture.CLIENT_ID), count, "famille révoquée après l'essai");
    }

    private Response refresh(String cookieHeader, String clientId) {
        List<String[]> pairs = new ArrayList<>();
        pairs.add(new String[] {"grant_type", "refresh_token"});
        if (clientId != null) {
            pairs.add(new String[] {"client_id", clientId});
        }
        String[] headers = cookieHeader == null ? new String[] {"Origin", IamFixture.ORIGIN}
                : new String[] {"Cookie", cookieHeader, "Origin", IamFixture.ORIGIN};
        return oauth.token(form(pairs), TestSupport.headers(headers));
    }
}
