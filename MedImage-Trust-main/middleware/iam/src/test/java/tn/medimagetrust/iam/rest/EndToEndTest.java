package tn.medimagetrust.iam.rest;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.NewCookie;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.SecurityContext;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.security.FingerprintCookie;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.security.TokenSecurityContext;
import tn.medimagetrust.common.token.AccessTokenClaims;
import tn.medimagetrust.common.token.AccessTokenVerifier;
import tn.medimagetrust.common.token.Base64Url;
import tn.medimagetrust.common.token.Footer;
import tn.medimagetrust.common.token.Paserk;
import tn.medimagetrust.common.token.PasetoV4Public;
import tn.medimagetrust.iam.keys.KeySchedule;
import tn.medimagetrust.iam.mfa.Totp;
import tn.medimagetrust.iam.oauth.Pkce;
import tn.medimagetrust.iam.password.PasswordPolicy;
import tn.medimagetrust.iam.testsupport.IamFixture;
import tn.medimagetrust.iam.testsupport.TestSigningKeyProvider;
import tn.medimagetrust.iam.testsupport.TestSupport;

import java.net.URI;
import java.security.KeyPair;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Bout en bout sans serveur : compte → TOTP → {@code /oauth/authorize} (PKCE) → {@code /oauth/token} → jeton vérifié
 * par {@link AccessTokenVerifier} de core → filtre d'authentification de core sur un {@code GET /whoami} simulé
 * (200) → {@code /logout} → même jeton : 401. Puis les tentatives obligatoires, chacune refusée de façon générique.
 */
@Tag("SEC02")
@DisplayName("iam de bout en bout : OAuth 2.1 + PKCE, TOTP, PASETO vérifié par core, déconnexion, refus génériques")
class EndToEndTest {

    private static final Pattern ACCESS = Pattern.compile("\"access_token\":\"([^\"]+)\"");
    private static final AtomicInteger IP = new AtomicInteger(1);

    private IamFixture f;
    private OAuthResource oauth;
    private IamFixture.TestAccount alice;

    @BeforeEach
    void setUp() {
        f = new IamFixture();
        oauth = new OAuthResource(f.components, f.clock);
        alice = f.createAccount("clinicien-h1", List.of(Roles.CLINICIEN));
    }

    /** Adresse neuve à chaque essai (le ralentissement par IP est testé à part). */
    private static String freshIp() {
        int n = IP.getAndIncrement();
        return "198.51." + ((n >> 8) & 0xff) + "." + (n & 0xff);
    }

    private static String verifier() {
        byte[] b = new byte[32];
        new java.security.SecureRandom().nextBytes(b);
        return Base64Url.encode(b);
    }

    /**
     * {@code state} fixe : iam est sans état, et les refus renvoyés par redirection portent le {@code state} ; à
     * {@code state} égal, deux refus de causes différentes doivent donner exactement la même réponse.
     */
    private static final String STATE = "etat-de-test-0123456789";

    private static String state() {
        return STATE;
    }

    private Response authorize(String login, String password, String totp, String redirect, String challenge,
                               String method, String ip) {
        MultivaluedMap<String, String> form = TestSupport.form("response_type", "code", "client_id",
                IamFixture.CLIENT_ID, "redirect_uri", redirect, "state", state(), "code_challenge", challenge,
                "code_challenge_method", method, "tenant", f.tenant.toString(), "username", login, "password", password,
                "totp", totp);
        return oauth.authorize(form, TestSupport.connection(ip));
    }

    private Response authorize(IamFixture.TestAccount a, String verifier) {
        return authorize(a.login(), a.passwordText(), f.totpNow(a), IamFixture.REDIRECT,
                Pkce.challengeOf(verifier), "S256", freshIp());
    }

    private static String code(Response r) {
        assertEquals(303, r.getStatus(), "redirection attendue");
        String q = URI.create(r.getHeaderString("Location")).getRawQuery();
        Matcher m = Pattern.compile("(?:^|&)code=([^&]+)").matcher(q);
        assertTrue(m.find());
        return m.group(1);
    }

    private Response exchange(String code, String redirect, String verifier) {
        return oauth.token(TestSupport.form("grant_type", "authorization_code", "client_id", IamFixture.CLIENT_ID,
                "code", code, "redirect_uri", redirect, "code_verifier", verifier), TestSupport.headers());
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

    private Response refresh(String refreshCookie, String origin) {
        String[] headers = origin == null
                ? new String[] {"Cookie", HttpSupport.REFRESH_COOKIE + "=" + refreshCookie}
                : new String[] {"Cookie", HttpSupport.REFRESH_COOKIE + "=" + refreshCookie, "Origin", origin};
        return oauth.token(TestSupport.form("grant_type", "refresh_token", "client_id", IamFixture.CLIENT_ID),
                TestSupport.headers(headers));
    }

    private int whoami(String token, String fingerprint) {
        IamFixture.ApiRequest r = new IamFixture.ApiRequest(token, fingerprint);
        f.apiFilter().filter(r.context());
        return r.whoamiStatus();
    }

    /** Connexion complète : renvoie la réponse de /oauth/token. */
    private Response login(IamFixture.TestAccount a) {
        String v = verifier();
        Response token = exchange(code(authorize(a, v)), IamFixture.REDIRECT, v);
        f.clock.advance(Duration.ofSeconds(30)); // pas TOTP suivant pour la connexion d'après
        return token;
    }

    private static String base32ToHexSecret(String uri) {
        Matcher m = Pattern.compile("secret=([A-Z2-7]+)").matcher(uri);
        assertTrue(m.find());
        String s = m.group(1);
        String alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        byte[] out = new byte[s.length() * 5 / 8];
        int buffer = 0;
        int bits = 0;
        int i = 0;
        for (char c : s.toCharArray()) {
            buffer = (buffer << 5) | alphabet.indexOf(c);
            bits += 5;
            if (bits >= 8) {
                out[i++] = (byte) (buffer >>> (bits - 8));
                bits -= 8;
            }
        }
        return java.util.HexFormat.of().formatHex(Arrays.copyOf(out, i));
    }

    @Test
    @DisplayName("Chaîne complète : compte → TOTP → authorize (PKCE) → token → AccessTokenVerifier → /whoami 200 → "
            + "réenrôlement TOTP → /logout → même jeton 401")
    void fullChain() {
        // Première connexion : le code TOTP juste confirme le secret créé avec le compte.
        String v = verifier();
        Response auth = authorize(alice, v);
        String location = auth.getHeaderString("Location");
        assertTrue(location.startsWith(IamFixture.REDIRECT + "?code="), location);
        assertTrue(location.contains("&iss=" + java.net.URLEncoder.encode(IamFixture.ISSUER,
                java.nio.charset.StandardCharsets.UTF_8)), "paramètre iss (RFC 9207)");
        assertEquals("no-store", auth.getHeaderString("Cache-Control"));
        Response tokenResponse = exchange(code(auth), IamFixture.REDIRECT, v);
        String access = accessToken(tokenResponse);
        String fingerprint = cookie(tokenResponse, FingerprintCookie.NAME);
        String refresh = cookie(tokenResponse, HttpSupport.REFRESH_COOKIE);
        NewCookie refreshCookie = tokenResponse.getCookies().get(HttpSupport.REFRESH_COOKIE);
        assertTrue(refreshCookie.isHttpOnly() && refreshCookie.isSecure() && "/".equals(refreshCookie.getPath())
                && refreshCookie.getDomain() == null && refreshCookie.getSameSite() == NewCookie.SameSite.STRICT,
                "__Host-mit-refresh : HttpOnly, Secure, SameSite=Strict, Path=/, sans Domain");
        NewCookie fgpCookie = tokenResponse.getCookies().get(FingerprintCookie.NAME);
        assertEquals(IamFixture.COOKIE_DOMAIN, fgpCookie.getDomain(),
                "__Secure-Fgp avec Domain=<domaine> : posé par iam.<domaine>, il doit atteindre api.<domaine>");
        assertEquals("/", fgpCookie.getPath());
        assertTrue(fgpCookie.isSecure() && fgpCookie.isHttpOnly());
        assertEquals(NewCookie.SameSite.STRICT, fgpCookie.getSameSite());
        assertEquals("no-store", tokenResponse.getHeaderString("Cache-Control"));

        // Vérification par core (aller-retour obligatoire), comme le ferait api.
        AccessTokenClaims claims = new AccessTokenVerifier(IamFixture.ISSUER, IamFixture.API_AUDIENCE,
                pid -> f.keys.find(pid, f.clock.instant()), f.revocations::isRevoked, f.clock).verify(access);
        assertEquals(alice.id().toString(), claims.sub());
        assertTrue(claims.aud().contains("medimage-api"));
        assertEquals(List.of(Roles.CLINICIEN), claims.roles());
        assertEquals(List.of("pwd", "otp", "mfa"), claims.amr());
        assertEquals("H1", claims.etab());
        assertTrue(!claims.exp().isAfter(claims.iat().plus(Duration.ofMinutes(5))));
        assertEquals(22, claims.jti().length(), "jti de 128 bits en base64url");
        assertEquals(FingerprintCookie.hash(fingerprint), claims.fph());
        assertEquals(f.keys.current(f.clock.instant()).paserkId(),
                Footer.parse(PasetoV4Public.unverifiedFooter(access)).paserkId());

        // Filtre d'authentification de core : GET /whoami simulé.
        assertEquals(200, whoami(access, fingerprint));
        assertEquals(401, whoami(access, null), "jeton sans son cookie d'empreinte");

        // Réenrôlement TOTP (authentifié, ré-authentification récente) : URI une fois, puis confirmation.
        MfaResource mfa = new MfaResource(f.components);
        SecurityContext sc = new TokenSecurityContext(MedImagePrincipal.of(claims), true);
        Response enroll = mfa.enroll(sc);
        assertEquals(200, enroll.getStatus());
        String uri = (String) enroll.getEntity();
        assertTrue(uri.contains("otpauth://totp/"));
        byte[] newSecret = java.util.HexFormat.of().parseHex(base32ToHexSecret(uri));
        f.clock.advance(Duration.ofSeconds(30));
        Response confirm = mfa.confirm(TestSupport.form("totp",
                Totp.code(newSecret, Totp.step(f.clock.instant()))), sc);
        assertEquals(200, confirm.getStatus());
        assertTrue(((String) confirm.getEntity()).contains("recovery_codes"));

        // Déconnexion : Origin exigée ; jti et famille révoqués, cookies effacés, LOGOUT dans l'audit.
        Response out = new LogoutResource(f.components).logout(TestSupport.headers("Authorization", "Bearer " + access,
                "Cookie", HttpSupport.REFRESH_COOKIE + "=" + refresh, "Origin", IamFixture.ORIGIN));
        assertEquals(200, out.getStatus());
        assertEquals(0, out.getCookies().get(HttpSupport.REFRESH_COOKIE).getMaxAge());
        assertEquals(0, out.getCookies().get(FingerprintCookie.NAME).getMaxAge());
        assertTrue(f.revocations.isRevoked(claims.jti()));
        assertTrue(f.audit.events.stream().anyMatch(e -> e.type() == AuditEventType.TOKEN_REVOKED
                && "logout".equals(e.reason())));
        assertEquals(401, whoami(access, fingerprint), "même jeton après déconnexion");
        assertEquals(400, refresh(refresh, IamFixture.ORIGIN).getStatus(), "famille révoquée");
    }

    // ----------------------------------------------------------------- PKCE, redirect_uri, codes

    @Test
    @DisplayName("code_challenge_method=plain : refus générique invalid_request renvoyé à la redirect_uri, sans code")
    void plainRefused() {
        String v = verifier();
        int codes = f.store.authCodeCount();
        Response plain = authorize(alice.login(), alice.passwordText(), f.totpNow(alice), IamFixture.REDIRECT, v,
                "plain", freshIp());
        assertEquals("invalid_request", TestSupport.authorizeError(plain));
        assertEquals(STATE, TestSupport.locationParam(plain, "state"));
        assertEquals(codes, f.store.authCodeCount(), "aucun code stocké");
    }

    @Test
    @DisplayName("redirect_uri différente d'un caractère : refus à authorize (jamais de redirection) et à l'échange")
    void redirectExact() {
        String v = verifier();
        Response r = authorize(alice.login(), alice.passwordText(), f.totpNow(alice),
                IamFixture.REDIRECT + "x", Pkce.challengeOf(v), "S256", freshIp());
        assertEquals(400, r.getStatus());
        assertNull(r.getHeaderString("Location"));
        String code = code(authorize(alice, v));
        Response x = exchange(code, IamFixture.REDIRECT.replace("retour", "retouR"), v);
        assertEquals(400, x.getStatus());
        assertEquals("{\"error\":\"invalid_grant\"}", x.getEntity());
    }

    @Test
    @DisplayName("Code réutilisé : refus, et les jetons issus du code sont révoqués (RFC 9700)")
    void codeReplay() {
        String v = verifier();
        String code = code(authorize(alice, v));
        Response first = exchange(code, IamFixture.REDIRECT, v);
        String access = accessToken(first);
        String fingerprint = cookie(first, FingerprintCookie.NAME);
        assertEquals(200, whoami(access, fingerprint));
        Response second = exchange(code, IamFixture.REDIRECT, v);
        assertEquals("{\"error\":\"invalid_grant\"}", second.getEntity());
        assertEquals(401, whoami(access, fingerprint), "jeton issu du code révoqué");
        assertEquals(400, refresh(cookie(first, HttpSupport.REFRESH_COOKIE), IamFixture.ORIGIN).getStatus());
    }

    @Test
    @DisplayName("Code expiré (61 s) et mauvais code_verifier : même refus invalid_grant")
    void expiredAndWrongVerifier() {
        String v = verifier();
        String code = code(authorize(alice, v));
        f.clock.advance(Duration.ofSeconds(61));
        Response expired = exchange(code, IamFixture.REDIRECT, v);
        f.clock.advance(Duration.ofSeconds(30));
        String v2 = verifier();
        Response wrong = exchange(code(authorize(alice, v2)), IamFixture.REDIRECT, verifier());
        assertEquals(400, expired.getStatus());
        assertEquals(expired.getEntity(), wrong.getEntity());
        assertEquals("{\"error\":\"invalid_grant\"}", wrong.getEntity());
    }

    @Test
    @DisplayName("grant_type password, implicit, client_credentials : refusés")
    void otherGrantsRefused() {
        for (String g : new String[] {"password", "implicit", "client_credentials"}) {
            Response r = oauth.token(TestSupport.form("grant_type", g, "client_id", IamFixture.CLIENT_ID,
                    "username", alice.login(), "password", "x"), TestSupport.headers());
            assertEquals(400, r.getStatus());
            assertEquals("{\"error\":\"unsupported_grant_type\"}", r.getEntity());
        }
    }

    // ----------------------------------------------------------------- rafraîchissement et Origin

    @Test
    @DisplayName("Rafraîchissement : rotation ; ancien jeton rejoué → toute la famille révoquée, jetons d'accès compris")
    void refreshReplayRevokesFamily() {
        Response t1 = login(alice);
        String r1 = cookie(t1, HttpSupport.REFRESH_COOKIE);
        Response t2 = refresh(r1, IamFixture.ORIGIN);
        String access2 = accessToken(t2);
        String fgp2 = cookie(t2, FingerprintCookie.NAME);
        String r2 = cookie(t2, HttpSupport.REFRESH_COOKIE);
        assertFalse(r1.equals(r2), "rotation");
        assertEquals(200, whoami(access2, fgp2));
        Response replay = refresh(r1, IamFixture.ORIGIN);
        assertEquals("{\"error\":\"invalid_grant\"}", replay.getEntity());
        assertEquals(401, whoami(access2, fgp2), "jeton d'accès de la famille révoqué");
        assertEquals(400, refresh(r2, IamFixture.ORIGIN).getStatus(), "jeton le plus récent révoqué aussi");
    }

    @Test
    @DisplayName("Origin absente ou étrangère (rafraîchissement, révocation, déconnexion) : 403, rien n'est révoqué")
    void originRequired() {
        Response t = login(alice);
        String r = cookie(t, HttpSupport.REFRESH_COOKIE);
        String access = accessToken(t);
        for (String origin : new String[] {null, "https://evil.example", "https://www.medimage.test.evil.example",
            "http://www.medimage.test", "null", "https://admin.medimage.test"}) {
            assertEquals(403, refresh(r, origin).getStatus(), String.valueOf(origin));
            String[] h = origin == null ? new String[] {"Authorization", "Bearer " + access}
                    : new String[] {"Authorization", "Bearer " + access, "Origin", origin};
            assertEquals(403, new LogoutResource(f.components).logout(TestSupport.headers(h)).getStatus());
            assertEquals(403, oauth.revoke(TestSupport.form(), TestSupport.headers(h)).getStatus());
        }
        assertEquals(403, oauth.revoke(TestSupport.form(), TestSupport.headers("Origin", IamFixture.ORIGIN,
                "Origin", IamFixture.ORIGIN)).getStatus(), "deux en-têtes Origin");
        assertTrue(f.revocations.revoked.isEmpty());
        assertEquals(200, refresh(r, IamFixture.ORIGIN).getStatus(), "le jeton est resté valable");
    }

    // ----------------------------------------------------------------- énumération, ralentissement, TOTP

    private Response wrongPassword(String login, String ip) {
        return authorize(login, f.randomPasswordText(), "000000", IamFixture.REDIRECT, Pkce.challengeOf(verifier()),
                "S256", ip);
    }

    private static Map<String, List<Object>> headersOf(Response r) {
        Map<String, List<Object>> m = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        m.putAll(r.getHeaders());
        return m;
    }

    @Test
    @DisplayName("Compte inconnu contre mauvais mot de passe : statut, corps et en-têtes identiques ; un Argon2id "
            + "chacun (le mauvais mot de passe est toujours vérifié) ; temps médians < 1,5")
    void noEnumeration() {
        long before = f.hasher.computations();
        Response unknown = wrongPassword("compte-inconnu", freshIp());
        assertEquals(before + 1, f.hasher.computations(), "compte inconnu : un Argon2id (entrée factice)");
        Response wrong = wrongPassword(alice.login(), freshIp());
        assertEquals(before + 2, f.hasher.computations(), "mauvais mot de passe : un Argon2id (vérification réelle)");
        assertEquals("access_denied", TestSupport.authorizeError(wrong));
        assertEquals(unknown.getStatus(), wrong.getStatus());
        assertEquals(unknown.getEntity(), wrong.getEntity());
        assertEquals(headersOf(unknown).toString(), headersOf(wrong).toString());
        // TOTP faux avec le bon mot de passe : même réponse aussi.
        Response badTotp = authorize(alice.login(), alice.passwordText(), "000000", IamFixture.REDIRECT,
                Pkce.challengeOf(verifier()), "S256", freshIp());
        assertEquals(wrong.getEntity(), badTotp.getEntity());
        assertEquals(headersOf(wrong).toString(), headersOf(badTotp).toString());

        long[] tUnknown = new long[50];
        long[] tWrong = new long[50];
        for (int i = 0; i < 50; i++) {
            long a = System.nanoTime();
            Response u = wrongPassword("inconnu-" + i, freshIp());
            long b = System.nanoTime();
            Response w = wrongPassword(alice.login(), freshIp());
            long c = System.nanoTime();
            tUnknown[i] = b - a;
            tWrong[i] = c - b;
            assertEquals(u.getEntity(), w.getEntity());
        }
        Arrays.sort(tUnknown);
        Arrays.sort(tWrong);
        double mu = (tUnknown[24] + tUnknown[25]) / 2.0;
        double mw = (tWrong[24] + tWrong[25]) / 2.0;
        double ratio = Math.max(mu, mw) / Math.min(mu, mw);
        assertTrue(ratio < 1.5, "rapport des temps médians : " + ratio);
    }

    @Test
    @DisplayName("130 caractères (et 1 Mio) : refusés sans aucun appel à Argon2id, même réponse qu'un mauvais mot de "
            + "passe, compte connu ou non ; 128 caractères : vérifiés")
    void tooLongRefusedWithoutArgon2id() {
        Response reference = wrongPassword(alice.login(), freshIp());
        long before = f.hasher.computations();
        for (String login : new String[] {alice.login(), "compte-inconnu"}) {
            for (String password : new String[] {"x".repeat(130), "é".repeat(130), "x".repeat(1 << 20)}) {
                Response r = authorize(login, password, f.totpNow(alice), IamFixture.REDIRECT,
                        Pkce.challengeOf(verifier()), "S256", freshIp());
                assertEquals(reference.getStatus(), r.getStatus());
                assertEquals(reference.getEntity(), r.getEntity());
                assertEquals(headersOf(reference).toString(), headersOf(r).toString());
            }
        }
        assertEquals(before, f.hasher.computations(), "aucun Argon2id pour une saisie de plus de 128 caractères");
        // Borne exacte : 128 caractères sont vérifiés (un Argon2id), 129 ne le sont pas.
        wrongPasswordOfLength(128);
        assertEquals(before + 1, f.hasher.computations());
        wrongPasswordOfLength(129);
        assertEquals(before + 1, f.hasher.computations());
    }

    private void wrongPasswordOfLength(int n) {
        Response r = authorize(alice.login(), "y".repeat(n), "000000", IamFixture.REDIRECT,
                Pkce.challengeOf(verifier()), "S256", freshIp());
        assertEquals("access_denied", TestSupport.authorizeError(r));
    }

    @Test
    @DisplayName("Client contourné : « password » et « 123456 » envoyés directement sont refusés par le serveur, sans "
            + "Argon2id ; la chaîne serveur de création les refuse aussi")
    void clientBypassedPasswordAnd123456() {
        Response reference = wrongPassword(alice.login(), freshIp());
        long before = f.hasher.computations();
        for (String p : new String[] {"password", "123456"}) {
            Response r = authorize(alice.login(), p, f.totpNow(alice), IamFixture.REDIRECT,
                    Pkce.challengeOf(verifier()), "S256", freshIp());
            assertEquals(reference.getEntity(), r.getEntity(), p);
            assertEquals(headersOf(reference).toString(), headersOf(r).toString(), p);
            PasswordPolicy.RefusedException e = assertThrows(PasswordPolicy.RefusedException.class,
                    () -> PasswordPolicy.load().hashNew(p.toCharArray(), f.hasher), p);
            assertFalse(e.getMessage().contains(p), "message sans la valeur");
        }
        assertEquals(before, f.hasher.computations(), "aucun Argon2id");
    }

    @Test
    @DisplayName("11 échecs : attente imposée (dossier : 5 échecs en 5 min → 1 min), bon mot de passe refusé à "
            + "l'identique ; accepté après l'attente (pas de verrouillage définitif)")
    void lockout() {
        Response reference = wrongPassword(alice.login(), freshIp());
        for (int i = 1; i < 11; i++) {
            Response r = wrongPassword(alice.login(), freshIp());
            assertEquals(reference.getEntity(), r.getEntity());
            assertEquals(headersOf(reference).toString(), headersOf(r).toString());
        }
        Response locked = authorize(alice.login(), alice.passwordText(), f.totpNow(alice), IamFixture.REDIRECT,
                Pkce.challengeOf(verifier()), "S256", freshIp());
        assertEquals(reference.getEntity(), locked.getEntity(), "même réponse pendant l'attente");
        assertEquals(headersOf(reference).toString(), headersOf(locked).toString());
        f.clock.advance(Duration.ofSeconds(61));
        assertEquals(303, authorize(alice, verifier()).getStatus(), "accepté après l'attente");
    }

    @Test
    @DisplayName("Par adresse : 6e échec en 5 min depuis la même IP → temporarily_unavailable renvoyé à la "
            + "redirect_uri avec Retry-After ≥ 60 s ; autre IP non bloquée")
    void ipThrottle() {
        for (int i = 0; i < 5; i++) {
            assertEquals("access_denied", TestSupport.authorizeError(wrongPassword("inconnu-ip-" + i,
                    "203.0.113.50")));
        }
        long before = f.hasher.computations();
        Response r = wrongPassword("inconnu-ip-x", "203.0.113.50");
        assertEquals("temporarily_unavailable", TestSupport.authorizeError(r));
        assertEquals(STATE, TestSupport.locationParam(r, "state"));
        assertTrue(Long.parseLong(r.getHeaderString("Retry-After")) >= 60);
        assertEquals(before, f.hasher.computations(), "adresse ralentie : aucun Argon2id");
        assertEquals(303, authorize(alice, verifier()).getStatus(), "autre adresse, autre compte : non bloqué");
    }

    @Test
    @DisplayName("TOTP rejoué : le même code, accepté une fois, est refusé ensuite (même réponse générique)")
    void totpReplay() {
        String totp = f.totpNow(alice);
        assertEquals(303, authorize(alice.login(), alice.passwordText(), totp, IamFixture.REDIRECT,
                Pkce.challengeOf(verifier()), "S256", freshIp()).getStatus());
        Response replay = authorize(alice.login(), alice.passwordText(), totp, IamFixture.REDIRECT,
                Pkce.challengeOf(verifier()), "S256", freshIp());
        assertEquals("access_denied", TestSupport.authorizeError(replay));
        assertTrue(f.audit.events.stream().anyMatch(e -> e.type() == AuditEventType.LOGIN_REFUSED
                && "totp_replay".equals(e.reason())), "rejeu journalisé avec sa raison");
    }

    @Test
    @DisplayName("Compte sans TOTP : refus (second facteur obligatoire pour tous les rôles) ; code de secours accepté une fois")
    void secondFactorMandatory() {
        Response noTotp = authorize(alice.login(), alice.passwordText(), null, IamFixture.REDIRECT,
                Pkce.challengeOf(verifier()), "S256", freshIp());
        assertEquals("access_denied", TestSupport.authorizeError(noTotp));
        login(alice); // première connexion : TOTP confirmé
        String recovery = alice.recoveryCodes().get(3);
        MultivaluedMap<String, String> form = TestSupport.form("response_type", "code", "client_id",
                IamFixture.CLIENT_ID, "redirect_uri", IamFixture.REDIRECT, "state", state(), "code_challenge",
                Pkce.challengeOf(verifier()), "code_challenge_method", "S256", "tenant", alice.tenant().toString(),
                "username", alice.login(), "password", alice.passwordText(), "recovery_code", recovery);
        assertEquals(303, oauth.authorize(form, TestSupport.connection(freshIp())).getStatus());
        Response again = oauth.authorize(form, TestSupport.connection(freshIp()));
        assertEquals("access_denied", TestSupport.authorizeError(again), "code de secours réutilisé");
    }

    // ----------------------------------------------------------------- clés

    @Test
    @DisplayName("Jeton signé par une clé retirée de jwks.json : 401 ; avant le retrait : 200")
    void retiredKey() {
        Response t = login(alice);
        String fingerprint = cookie(t, FingerprintCookie.NAME);
        AccessTokenClaims base = new AccessTokenVerifier(IamFixture.ISSUER, IamFixture.API_AUDIENCE,
                pid -> f.keys.find(pid, f.clock.instant()), f.revocations::isRevoked, f.clock).verify(accessToken(t));
        KeyPair old = TestSigningKeyProvider.newPair();
        Instant now = f.clock.instant();
        f.keys.addKey(old, now.plusSeconds(1));
        f.keys.addKey(now.plusSeconds(2));
        f.clock.advance(Duration.ofSeconds(3));
        assertEquals(200, whoami(sign(base, old), fingerprint), "clé remplacée mais encore publiée");
        f.clock.advance(KeySchedule.GRACE);
        assertEquals(401, whoami(sign(base, old), fingerprint), "clé retirée de jwks.json");
        String jwks = (String) new WellKnownResource(f.components, f.clock).jwks().getEntity();
        assertFalse(jwks.contains(Paserk.k4Pid(old.getPublic())));
    }

    /** Jeton valide maintenant (mêmes revendications), signé par la paire donnée. */
    private String sign(AccessTokenClaims c, KeyPair kp) {
        Instant now = f.clock.instant();
        AccessTokenClaims fresh = new AccessTokenClaims(c.iss(), c.sub(), c.tid(), c.aud(), now, now,
                now.plus(Duration.ofMinutes(5)), "jti-" + UUID.randomUUID().toString().substring(0, 18), c.roles(),
                c.authTime(), c.amr(), c.fph(), c.etab(), null, c.rolesVersion());
        return PasetoV4Public.sign(fresh.toJson(), new Footer(Paserk.k4Pid(kp.getPublic())).toBytes(),
                AccessTokenVerifier.IMPLICIT_ASSERTION, kp.getPrivate());
    }

    @Test
    @DisplayName("Métadonnées RFC 8414 : seulement S256, code, authorization_code et refresh_token")
    void metadata() {
        String m = (String) new WellKnownResource(f.components, f.clock).metadata().getEntity();
        assertTrue(m.contains("\"code_challenge_methods_supported\":[\"S256\"]"), m);
        assertTrue(m.contains("\"grant_types_supported\":[\"authorization_code\",\"refresh_token\"]"));
        assertFalse(m.contains("plain") || m.contains("password") || m.contains("implicit"));
        Response jwks = new WellKnownResource(f.components, f.clock).jwks();
        assertEquals("public, max-age=300", jwks.getHeaderString("Cache-Control"));
    }

    @Test
    @DisplayName("Audit en panne : aucune connexion accordée (temporarily_unavailable renvoyé à la redirect_uri), "
            + "jamais un code ni un jeton")
    void auditDown() {
        f.audit.fail = true;
        int codes = f.store.authCodeCount();
        Response r = authorize(alice, verifier());
        assertEquals("temporarily_unavailable", TestSupport.authorizeError(r));
        assertEquals(codes, f.store.authCodeCount(), "aucun code stocké");
    }
}
