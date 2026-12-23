package tn.medimagetrust.iam.rest;

import jakarta.json.Json;
import jakarta.json.JsonObject;
import jakarta.json.JsonObjectBuilder;
import jakarta.json.JsonString;
import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.token.Base64Url;
import tn.medimagetrust.iam.mfa.Totp;
import tn.medimagetrust.iam.oauth.Pkce;
import tn.medimagetrust.iam.password.PasswordHasher;
import tn.medimagetrust.iam.testsupport.IamFixture;
import tn.medimagetrust.iam.testsupport.LogCapture;
import tn.medimagetrust.iam.testsupport.TestSupport;

import java.math.BigInteger;
import java.time.Duration;
import java.util.Arrays;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Activation par le titulaire : usage unique, échéance, refus identiques, mot de passe actuel exigé après réinitialisation. */
@Tag("SEC02")
@DisplayName("/activation : code à usage unique, refus générique, sessions fermées")
class ActivationResourceTest {

    private static final String BEGIN = "/activation/debut";
    private static final String END = "/activation/fin";
    private static final String GENERIC = "{\"error\":\"access_denied\"}";
    private static final AtomicInteger IP = new AtomicInteger(1);

    private IamFixture f;
    private AccountApi api;
    private OAuthResource oauth;
    private IamFixture.TestAccount admin;

    @BeforeEach
    void setUp() {
        f = new IamFixture(new PasswordHasher.Params(1024, 1, 1));
        api = new AccountApi(f);
        oauth = new OAuthResource(f.components, f.clock);
        admin = f.createAccount("admin-h1", List.of(Roles.ADMINISTRATEUR));
    }

    // ------------------------------------------------------------------------------------------------- aides

    private void freshIp() {
        int n = IP.getAndIncrement();
        api.clientIp = "198.18." + ((n >> 8) & 0xff) + "." + (n & 0xff);
    }

    private JsonObject newAccount(String login) {
        AccountApi.Answer a = api.as(f.tenant, admin.id(), Roles.ADMINISTRATEUR).post("/admin/comptes",
                "{\"identifiant\":\"" + login + "\",\"roles\":[\"clinicien\"]}");
        assertEquals(201, a.status(), a.body());
        return a.json();
    }

    private String reset(UUID account) {
        AccountApi.Answer a = api.as(f.tenant, admin.id(), Roles.ADMINISTRATEUR)
                .post("/admin/comptes/" + account + "/second-facteur", null);
        assertEquals(200, a.status(), a.body());
        return a.json().getString("codeActivation");
    }

    private JsonObjectBuilder claim(String login, String code) {
        return claim(f.tenant.toString(), login, code);
    }

    private static JsonObjectBuilder claim(String tenant, String login, String code) {
        return Json.createObjectBuilder().add("tenant", tenant).add("identifiant", login).add("code", code);
    }

    private AccountApi.Answer begin(String login, String code) {
        freshIp();
        return api.anonymous().post(BEGIN, claim(login, code).build().toString());
    }

    private AccountApi.Answer end(String login, String code, String password, String totp) {
        freshIp();
        return api.anonymous().post(END, claim(login, code).add("motDePasse", password).add("totp", totp).build()
                .toString());
    }

    /** Secret de l'URI {@code otpauth} (base32, RFC 4648), décodé à part du code testé. */
    private static byte[] secret(AccountApi.Answer started) {
        assertEquals(200, started.status(), started.body());
        return secret(started.json().getString("otpauthUri"));
    }

    static byte[] secret(String otpauthUri) {
        Matcher m = Pattern.compile("[?&]secret=([A-Z2-7]+)").matcher(otpauthUri);
        assertTrue(m.find());
        BigInteger bits = BigInteger.ZERO;
        for (char c : m.group(1).toCharArray()) {
            bits = bits.shiftLeft(5).or(BigInteger.valueOf("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c)));
        }
        int length = m.group(1).length() * 5 / 8;
        byte[] raw = bits.shiftRight(m.group(1).length() * 5 - length * 8).toByteArray();
        byte[] out = new byte[length];
        int copied = Math.min(raw.length, length);
        System.arraycopy(raw, raw.length - copied, out, length - copied, copied);
        return out;
    }

    private String totp(byte[] secret) {
        return Totp.code(secret, Totp.step(f.clock.instant()));
    }

    /** Connexion jusqu'à la réponse d'autorisation, avec son vérifieur PKCE. */
    private Response authorize(String login, String password, String totp, String recovery, String verifier) {
        freshIp();
        return oauth.authorize(TestSupport.form("response_type", "code", "client_id", IamFixture.CLIENT_ID,
                "redirect_uri", IamFixture.REDIRECT, "state", "etat-activation-0123456789", "code_challenge",
                Pkce.challengeOf(verifier), "code_challenge_method", "S256", "tenant", f.tenant.toString(), "username",
                login, "password", password, "totp", totp, "recovery_code", recovery),
                TestSupport.connection(api.clientIp));
    }

    private String verifier() {
        byte[] b = new byte[32];
        f.random.nextBytes(b);
        return Base64Url.encode(b);
    }

    private Response exchange(Response authorized, String verifier) {
        String code = TestSupport.locationParam(authorized, "code");
        assertTrue(code != null, "connexion refusée");
        return oauth.token(TestSupport.form("grant_type", "authorization_code", "client_id", IamFixture.CLIENT_ID,
                "code", code, "redirect_uri", IamFixture.REDIRECT, "code_verifier", verifier), TestSupport.headers());
    }

    private Response refresh(String cookie) {
        return oauth.token(TestSupport.form("grant_type", "refresh_token", "client_id", IamFixture.CLIENT_ID),
                TestSupport.headers("Cookie", "__Host-mit-refresh=" + cookie, "Origin", IamFixture.ORIGIN));
    }

    private static String refreshCookie(Response r) {
        assertEquals(200, r.getStatus(), String.valueOf(r.getEntity()));
        return r.getCookies().get("__Host-mit-refresh").getValue();
    }

    private String lastReason() {
        return f.audit.events.getLast().reason();
    }

    // ------------------------------------------------------------------------------------------------- compte neuf

    @Test
    @DisplayName("Compte neuf : mot de passe et second facteur choisis par le titulaire, codes de secours une fois, puis connexion")
    void activateNewAccount() {
        JsonObject created = newAccount("bob-h1");
        String code = created.getString("codeActivation");
        String password = f.randomPasswordText();
        try (LogCapture log = new LogCapture()) {
            AccountApi.Answer started = begin("bob-h1", code.toLowerCase(java.util.Locale.ROOT).replace("-", " "));
            byte[] secret = secret(started);
            assertEquals("nouveau", started.json().getString("motDePasse"));
            assertEquals("no-store", started.cacheControl());
            assertEquals("access_denied", TestSupport.authorizeError(authorize("bob-h1", password, totp(secret), null,
                    verifier())), "pas encore activé");
            assertEquals("account_pending", lastReason());

            String totp = totp(secret);
            AccountApi.Answer done = end("bob-h1", code, password, totp);
            assertEquals(200, done.status(), done.body());
            assertEquals("no-store", done.cacheControl());
            List<String> recovery = done.json().getJsonArray("codesSecours").getValuesAs(JsonString::getString);
            assertEquals(10, recovery.size());
            AuditEvent e = f.audit.events.getLast();
            assertEquals(AuditEventType.ACCOUNT_ADMIN, e.type());
            assertEquals("account_activated", e.reason());
            assertEquals(created.getJsonObject("compte").getString("id"), e.actor(), "le titulaire, pas l'administrateur");

            assertEquals(400, end("bob-h1", code, password, totp).status(), "code à usage unique");
            assertEquals(400, begin("bob-h1", code).status(), "code à usage unique");
            assertEquals("access_denied", TestSupport.authorizeError(authorize("bob-h1", password, totp, null, verifier())),
                    "code TOTP de l'activation déjà utilisé");
            f.clock.advance(Duration.ofSeconds(30));
            String v = verifier();
            assertEquals(200, exchange(authorize("bob-h1", password, totp(secret), null, v), v).getStatus());
            v = verifier();
            assertEquals(200, exchange(authorize("bob-h1", password, null, recovery.getFirst(), v), v).getStatus(),
                    "code de secours");
            for (String s : List.of(code, code.replace("-", ""), password, recovery.get(1), totp)) {
                assertFalse(String.join("\n", log.lines()).contains(s), "secret dans le journal");
            }
            assertTrue(f.audit.events.stream().noneMatch(x -> String.valueOf(x).contains(code)));
        }
    }

    @Test
    @DisplayName("Mot de passe refusé par la politique ou code TOTP faux : 422, le code d'activation reste ouvert")
    void correctableRefusals() {
        String code = newAccount("bob-h1").getString("codeActivation");
        String password = f.randomPasswordText();
        assertEquals(400, end("bob-h1", code, password, "123456").status(), "première étape jamais faite");
        byte[] secret = secret(begin("bob-h1", code));
        AccountApi.Answer weak = end("bob-h1", code, "court", totp(secret));
        assertEquals(422, weak.status());
        assertEquals("{\"error\":\"mot_de_passe_refuse\",\"motif\":\"too_short\"}", weak.body());
        String wrong = totp(secret).equals("000000") ? "111111" : "000000";
        AccountApi.Answer bad = end("bob-h1", code, password, wrong);
        assertEquals(422, bad.status());
        assertEquals("{\"error\":\"totp_refuse\"}", bad.body());
        byte[] second = secret(begin("bob-h1", code));
        assertFalse(Arrays.equals(secret, second), "secret neuf à chaque début");
        assertEquals(422, end("bob-h1", code, password, totp(secret)).status(), "seul le dernier secret compte");
        assertEquals(200, end("bob-h1", code, password, totp(second)).status());
    }

    @Test
    @DisplayName("Même refus pour toutes les causes ; la raison n'est écrite que côté serveur ; un Argon2id à chaque fois")
    void sameRefusal() {
        String code = newAccount("bob-h1").getString("codeActivation");
        String wrong = "AAAA-AAAA-AAAA-AAAA";
        IamFixture.TestAccount alice = f.createAccount("alice-h1", List.of(Roles.CLINICIEN));
        JsonObject carol = newAccount("carol-h1");
        assertEquals(200, api.call("PATCH", "/admin/comptes/" + carol.getJsonObject("compte").getString("id"),
                "{\"actif\":false}").status());
        UUID suspended = f.newTenant("suspendu");
        f.store.suspendTenant(suspended);

        record Case(String label, String tenant, String login, String code, String reason) {
        }
        for (Case c : List.of(new Case("code faux", f.tenant.toString(), "bob-h1", wrong, "bad_activation"),
                new Case("identifiant inconnu", f.tenant.toString(), "inconnu-h1", code, "unknown_login"),
                new Case("aucun code ouvert", f.tenant.toString(), alice.login(), code, "no_activation"),
                new Case("compte désactivé", f.tenant.toString(), "carol-h1", carol.getString("codeActivation"),
                        "account_disabled"),
                new Case("établissement inconnu", UUID.randomUUID().toString(), "bob-h1", code, "tenant_unknown"),
                new Case("établissement suspendu", suspended.toString(), "bob-h1", code, "tenant_unknown"),
                new Case("établissement mal formé", "x", "bob-h1", code, "tenant_unknown"),
                new Case("code mal formé", f.tenant.toString(), "bob-h1", "1234", "bad_activation"))) {
            freshIp();
            AccountApi.Answer a = api.anonymous().post(BEGIN, claim(c.tenant(), c.login(), c.code()).build().toString());
            assertEquals(400, a.status(), c.label());
            assertEquals(GENERIC, a.body(), c.label());
            assertEquals(c.reason(), lastReason(), c.label());
            assertEquals(AuditEventType.LOGIN_REFUSED, f.audit.events.getLast().type());
            freshIp();
            AccountApi.Answer e = api.post(END, claim(c.tenant(), c.login(), c.code()).add("motDePasse", "court")
                    .add("totp", "000000").build().toString());
            assertEquals(400, e.status(), c.label());
            assertEquals(GENERIC, e.body(), c.label() + " : rien sur le mot de passe ni le TOTP avant un code juste");
        }
    }

    @Test
    @DisplayName("Code échu après 24 heures, remplacé par un nouveau, ou annulé par une désactivation : refusé")
    void expiryAndReplacement() {
        JsonObject created = newAccount("bob-h1");
        String id = created.getJsonObject("compte").getString("id");
        f.clock.advance(Duration.ofHours(24).minusSeconds(1));
        assertEquals(200, begin("bob-h1", created.getString("codeActivation")).status(), "encore valable");
        f.clock.advance(Duration.ofSeconds(1));
        assertEquals(400, begin("bob-h1", created.getString("codeActivation")).status());
        assertEquals("activation_expired", lastReason());

        String renewed = api.as(f.tenant, admin.id(), Roles.ADMINISTRATEUR)
                .post("/admin/comptes/" + id + "/activation", null).json().getString("codeActivation");
        assertEquals(400, begin("bob-h1", created.getString("codeActivation")).status(), "ancien code");
        assertEquals(200, begin("bob-h1", renewed).status());
    }

    @Test
    @DisplayName("Essais répétés : attente par compte même depuis des adresses différentes, puis 429 par adresse")
    void throttled() {
        String code = newAccount("bob-h1").getString("codeActivation");
        for (int i = 0; i < 5; i++) {
            assertEquals(400, begin("bob-h1", "AAAA-AAAA-AAAA-AAAA").status());
        }
        assertEquals(400, begin("bob-h1", code).status(), "code juste refusé pendant l'attente");
        assertEquals("locked", lastReason());
        api.clientIp = "198.51.100.200";
        AccountApi.Answer last = null;
        for (int i = 0; i < 200 && (last == null || last.status() == 400); i++) {
            last = api.anonymous().post(BEGIN, claim("inconnu-" + i, "AAAA-AAAA-AAAA-AAAA").build().toString());
        }
        assertEquals(429, last.status());
        f.clock.advance(Duration.ofMinutes(16));
        assertEquals(200, begin("bob-h1", code).status(), "attente finie");
    }

    @Test
    @DisplayName("Origine absente ou étrangère : 403 ; corps mal formé : 400 ; aucun compte touché")
    void requestShape() {
        String code = newAccount("bob-h1").getString("codeActivation");
        for (String origin : new String[] {null, "https://intrus.test"}) {
            api.origin = origin;
            assertEquals(403, begin("bob-h1", code).status());
        }
        api.origin = IamFixture.ORIGIN;
        String extra = claim("bob-h1", code).add("motDePasse", "x").build().toString();
        for (String body : List.of("", "[]", "{}", extra, "{\"tenant\":1}", "x".repeat(9000))) {
            assertEquals(400, api.anonymous().post(BEGIN, body).status());
        }
        assertEquals(400, api.post(END, claim("bob-h1", code).build().toString()).status(), "champs absents");
    }

    @Test
    @DisplayName("Journal d'audit indisponible à la fin : 503, compte non activé, code toujours valable")
    void auditFirst() {
        String code = newAccount("bob-h1").getString("codeActivation");
        byte[] secret = secret(begin("bob-h1", code));
        String password = f.randomPasswordText();
        f.audit.fail = true;
        assertEquals(503, end("bob-h1", code, password, totp(secret)).status());
        f.audit.fail = false;
        assertFalse(f.store.findAccountByLogin(f.tenant, "bob-h1").orElseThrow().activated());
        assertEquals(200, end("bob-h1", code, password, totp(secret)).status());
    }

    // ------------------------------------------------------------------------------------------------- second facteur

    @Test
    @DisplayName("Second facteur réinitialisé : le code seul ne suffit pas, le mot de passe actuel est exigé et reste le même")
    void resetNeedsCurrentPassword() {
        IamFixture.TestAccount alice = f.createAccount("alice-h1", List.of(Roles.CLINICIEN));
        String code = reset(alice.id());
        AccountApi.Answer started = begin("alice-h1", code);
        assertEquals("actuel", started.json().getString("motDePasse"));
        byte[] secret = secret(started);
        // L'administrateur connaît le code, pas le mot de passe : il ne prend pas le compte.
        AccountApi.Answer stolen = end("alice-h1", code, f.randomPasswordText(), totp(secret));
        assertEquals(400, stolen.status());
        assertEquals(GENERIC, stolen.body());
        assertEquals("bad_password", lastReason());
        assertEquals(1, f.store.findAccount(f.tenant, alice.id()).orElseThrow().throttle().failedCount(),
                "compté comme un échec de connexion");
        assertEquals("access_denied", TestSupport.authorizeError(authorize("alice-h1", alice.passwordText(),
                f.totpNow(alice), null, verifier())), "ancien second facteur");
        assertEquals("access_denied", TestSupport.authorizeError(authorize("alice-h1", alice.passwordText(), null,
                alice.recoveryCodes().getFirst(), verifier())), "ancien code de secours");

        String totp = totp(secret);
        assertEquals(200, end("alice-h1", code, alice.passwordText(), totp).status());
        f.clock.advance(Duration.ofSeconds(30));
        String v = verifier();
        assertEquals(200, exchange(authorize("alice-h1", alice.passwordText(), totp(secret), null, v), v).getStatus(),
                "mot de passe inchangé");
    }

    @Test
    @DisplayName("Réinitialisation ou désactivation : sessions ouvertes fermées, même après activation ou réactivation")
    void sessionsAreClosed() {
        IamFixture.TestAccount alice = f.createAccount("alice-h1", List.of(Roles.CLINICIEN));
        String v = verifier();
        String cookie = refreshCookie(exchange(authorize("alice-h1", alice.passwordText(), f.totpNow(alice), null, v), v));
        f.clock.advance(Duration.ofSeconds(30));
        String v2 = verifier();
        Response pendingCode = authorize("alice-h1", alice.passwordText(), f.totpNow(alice), null, v2);
        f.clock.advance(Duration.ofSeconds(10));

        String code = reset(alice.id());
        assertEquals(400, exchange(pendingCode, v2).getStatus(), "code d'autorisation d'avant");
        assertEquals("account_pending", lastReason());
        f.clock.advance(Duration.ofSeconds(30)); // un pas TOTP ne sert qu'une fois, même après un changement de secret
        byte[] secret = secret(begin("alice-h1", code));
        assertEquals(200, end("alice-h1", code, alice.passwordText(), totp(secret)).status());
        assertEquals(400, refresh(cookie).getStatus(), "session d'avant la réinitialisation");
        assertEquals("session_closed", lastReason());

        f.clock.advance(Duration.ofSeconds(30));
        String v3 = verifier();
        String fresh = refreshCookie(exchange(authorize("alice-h1", alice.passwordText(), totp(secret), null, v3), v3));
        f.clock.advance(Duration.ofSeconds(5));
        api.as(f.tenant, admin.id(), Roles.ADMINISTRATEUR);
        assertEquals(200, api.call("PATCH", "/admin/comptes/" + alice.id(), "{\"actif\":false}").status());
        assertEquals(200, api.call("PATCH", "/admin/comptes/" + alice.id(), "{\"actif\":true}").status());
        assertEquals(400, refresh(fresh).getStatus(), "désactivé puis réactivé : ancienne session fermée");
        assertEquals("session_closed", lastReason());
    }

    @Test
    @DisplayName("/mfa : un jeton d'avant la réinitialisation n'enrôle plus de second facteur")
    void oldTokenCannotEnroll() {
        IamFixture.TestAccount alice = f.createAccount("alice-h1", List.of(Roles.CLINICIEN));
        var mfa = f.components.services().orElseThrow().mfa();
        var before = f.clock.instant();
        assertTrue(mfa.enroll(f.tenant, alice.id(), before).isPresent());
        f.clock.advance(Duration.ofSeconds(5));
        String code = reset(alice.id());
        assertTrue(mfa.enroll(f.tenant, alice.id(), before).isEmpty());
        assertTrue(mfa.enroll(f.tenant, alice.id(), f.clock.instant()).isEmpty(), "aucun second facteur : code exigé");
        byte[] secret = secret(begin("alice-h1", code));
        assertEquals(200, end("alice-h1", code, alice.passwordText(), totp(secret)).status());
        assertTrue(mfa.enroll(f.tenant, alice.id(), before).isEmpty(), "session d'avant");
        assertNotEquals(true, mfa.confirm(f.tenant, alice.id(), before, totp(secret)).isPresent());
    }

    // ------------------------------------------------------------------------------------------------- mot de passe oublié

    private String forget(UUID account) {
        AccountApi.Answer a = api.as(f.tenant, admin.id(), Roles.ADMINISTRATEUR)
                .post("/admin/comptes/" + account + "/mot-de-passe", null);
        assertEquals(200, a.status(), a.body());
        return a.json().getString("codeActivation");
    }

    @Test
    @DisplayName("Mot de passe oublié : le titulaire choisit mot de passe et second facteur ; les anciens ne valent plus rien")
    void forgottenPassword() {
        IamFixture.TestAccount alice = f.createAccount("alice-h1", List.of(Roles.CLINICIEN));
        String code = forget(alice.id());
        assertEquals("access_denied", TestSupport.authorizeError(authorize("alice-h1", alice.passwordText(),
                f.totpNow(alice), null, verifier())), "ancien mot de passe");
        AccountApi.Answer started = begin("alice-h1", code);
        assertEquals("nouveau", started.json().getString("motDePasse"));
        byte[] secret = secret(started);
        String password = f.randomPasswordText();
        assertEquals(200, end("alice-h1", code, password, totp(secret)).status());
        assertEquals(400, begin("alice-h1", code).status(), "code à usage unique");
        f.clock.advance(Duration.ofSeconds(30));
        assertEquals("access_denied", TestSupport.authorizeError(authorize("alice-h1", alice.passwordText(), totp(secret),
                null, verifier())), "ancien mot de passe");
        f.clock.advance(Duration.ofSeconds(30));
        String v = verifier();
        Response tokens = exchange(authorize("alice-h1", password, totp(secret), null, v), v);
        assertEquals(200, tokens.getStatus());
        assertEquals(alice.id(), f.store.findAccountByLogin(f.tenant, "alice-h1").orElseThrow().id(), "même compte");
    }

    // ------------------------------------------------------------------------------------------------- refus immédiat

    /** Session ouverte : jeton d'accès, empreinte et cookie de rafraîchissement. */
    private record Session(String access, String fingerprint, String cookie) {
    }

    private Session session(IamFixture.TestAccount a) {
        f.clock.advance(Duration.ofSeconds(30));
        String v = verifier();
        return session(exchange(authorize(a.login(), a.passwordText(), f.totpNow(a), null, v), v));
    }

    private static Session session(Response r) {
        String cookie = refreshCookie(r);
        Matcher m = Pattern.compile("\"access_token\":\"([^\"]+)\"").matcher(String.valueOf(r.getEntity()));
        assertTrue(m.find());
        return new Session(m.group(1), r.getCookies().get("__Secure-Fgp").getValue(), cookie);
    }

    /** Requête suivante vers api, avec le filtre d'authentification de core. */
    private int whoami(Session s) {
        IamFixture.ApiRequest r = new IamFixture.ApiRequest(s.access(), s.fingerprint());
        f.apiFilter().filter(r.context());
        return r.whoamiStatus();
    }

    private void switchTo(UUID account, boolean active) {
        assertEquals(200, api.as(f.tenant, admin.id(), Roles.ADMINISTRATEUR).call("PATCH", "/admin/comptes/" + account,
                "{\"actif\":" + active + "}").status());
    }

    @Test
    @DisplayName("Jeton émis, compte désactivé, requête suivante refusée : toutes ses familles, sans attendre, et même après une "
            + "réactivation ; un autre compte n'est pas touché")
    void disabledAccountIsRefusedAtOnce() {
        IamFixture.TestAccount alice = f.createAccount("alice-h1", List.of(Roles.CLINICIEN));
        IamFixture.TestAccount bob = f.createAccount("bob-h1", List.of(Roles.CLINICIEN));
        Session first = session(alice);
        Session second = session(alice); // autre famille
        Session other = session(bob);
        for (Session s : List.of(first, second, other)) {
            assertEquals(200, whoami(s));
        }
        var oauthService = f.components.services().orElseThrow().oauth();
        assertTrue(oauthService.verifyIamToken(first.access()).isPresent());

        switchTo(alice.id(), false); // l'horloge n'avance pas : le refus ne vient pas de l'expiration
        assertEquals(401, whoami(first));
        assertEquals(401, whoami(second));
        assertTrue(oauthService.verifyIamToken(first.access()).isEmpty(), "iam refuse aussi");
        assertEquals(200, whoami(other));

        f.clock.advance(Duration.ofSeconds(1));
        switchTo(alice.id(), true);
        assertEquals(200, whoami(session(alice)), "nouvelle connexion après réactivation");
        switchTo(alice.id(), false);
        switchTo(alice.id(), true);
        assertEquals(401, whoami(second), "ancienne session fermée");
    }

    @Test
    @DisplayName("Rôles changés : jeton déjà émis refusé dès la requête suivante, par api et par iam ; le rafraîchissement donne les "
            + "nouveaux rôles ; rôle rendu : l'ancien jeton reste refusé ; un autre compte n'est pas touché")
    void changedRolesAreRefusedAtOnce() {
        IamFixture.TestAccount alice = f.createAccount("alice-h1", List.of(Roles.CLINICIEN, Roles.RESPONSABLE_SECURITE));
        IamFixture.TestAccount bob = f.createAccount("bob-h1", List.of(Roles.CLINICIEN));
        Session before = session(alice);
        Session other = session(bob);
        assertEquals(200, whoami(before));
        AccountApi.Answer changed = api.as(f.tenant, admin.id(), Roles.ADMINISTRATEUR)
                .call("PATCH", "/admin/comptes/" + alice.id(), "{\"roles\":[\"" + Roles.CLINICIEN + "\"]}");
        assertEquals(200, changed.status(), changed.body());
        assertEquals(401, whoami(before), "l'horloge n'a pas avancé");
        var oauthService = f.components.services().orElseThrow().oauth();
        assertTrue(oauthService.verifyIamToken(before.access()).isEmpty(), "iam aussi");
        assertEquals(200, whoami(other));

        Session renewed = session(refresh(before.cookie())); // la session continue, avec les nouveaux rôles
        assertEquals(200, whoami(renewed));
        var claims = oauthService.verifyIamToken(renewed.access()).orElseThrow();
        assertEquals(List.of(Roles.CLINICIEN), claims.roles());
        assertEquals(2, claims.rolesVersion());

        assertEquals(200, api.as(f.tenant, admin.id(), Roles.ADMINISTRATEUR).call("PATCH", "/admin/comptes/" + alice.id(),
                "{\"roles\":[\"" + Roles.CLINICIEN + "\",\"" + Roles.RESPONSABLE_SECURITE + "\"]}").status());
        assertEquals(401, whoami(before), "rôle rendu : ancien jeton toujours refusé");
    }

    @Test
    @DisplayName("Second facteur ou mot de passe réinitialisé : jeton d'avant refusé dès la requête suivante")
    void resetIsRefusedAtOnce() {
        for (String path : List.of("/second-facteur", "/mot-de-passe")) {
            IamFixture.TestAccount a = f.createAccount("compte" + path.replace('/', '-'), List.of(Roles.CLINICIEN));
            Session s = session(a);
            f.clock.advance(Duration.ofSeconds(1));
            assertEquals(200, whoami(s));
            assertEquals(200, api.as(f.tenant, admin.id(), Roles.ADMINISTRATEUR)
                    .post("/admin/comptes/" + a.id() + path, null).status());
            assertEquals(401, whoami(s), path);
            assertEquals(400, refresh(s.cookie()).getStatus(), path);
        }
    }

    // ------------------------------------------------------------------------------------------------- cookie après désactivation

    private long reuses(int start) {
        return f.audit.events.subList(start, f.audit.events.size()).stream()
                .filter(e -> e.reason().equals("refresh_reuse")).count();
    }

    @Test
    @DisplayName("Compte désactivé : son cookie, présenté plusieurs fois, est refusé, sans être noté comme une réutilisation")
    void refusedCookieIsNotATheft() {
        IamFixture.TestAccount alice = f.createAccount("alice-h1", List.of(Roles.CLINICIEN));
        Session s = session(alice);
        f.clock.advance(Duration.ofSeconds(5));
        switchTo(alice.id(), false);
        int start = f.audit.events.size();
        for (int i = 0; i < 3; i++) {
            Response r = refresh(s.cookie());
            assertEquals(400, r.getStatus());
            assertEquals("account_disabled", lastReason());
            assertTrue(r.getCookies().isEmpty(), "aucun cookie dans un refus");
        }
        switchTo(alice.id(), true);
        assertEquals(400, refresh(s.cookie()).getStatus());
        assertEquals("session_closed", lastReason());
        assertEquals(0, reuses(start));
    }

    @Test
    @DisplayName("Vrai vol : un cookie déjà échangé et rejoué reste une réutilisation, avant comme après la désactivation")
    void realTheftIsStillDetected() {
        IamFixture.TestAccount alice = f.createAccount("alice-h1", List.of(Roles.CLINICIEN));
        Session s = session(alice);
        String next = refreshCookie(refresh(s.cookie()));
        f.clock.advance(Duration.ofSeconds(5));
        switchTo(alice.id(), false);
        int start = f.audit.events.size();
        assertEquals(400, refresh(s.cookie()).getStatus());
        assertEquals("refresh_reuse", lastReason());
        assertTrue(reuses(start) > 0);
        assertEquals(400, refresh(next).getStatus());
        assertEquals("account_disabled", lastReason());

        IamFixture.TestAccount bob = f.createAccount("bob-h1", List.of(Roles.CLINICIEN));
        Session b = session(bob);
        Session rotated = session(refresh(b.cookie()));
        assertEquals(200, whoami(rotated));
        assertEquals(400, refresh(b.cookie()).getStatus());
        assertEquals("refresh_reuse", lastReason());
        assertEquals(401, whoami(rotated), "famille révoquée");
        assertEquals(400, refresh(rotated.cookie()).getStatus());
        assertEquals("family_revoked", lastReason());
        assertEquals(400, refresh(rotated.cookie()).getStatus());
        assertEquals("family_revoked", lastReason(), "jamais échangé : pas une réutilisation");
    }

    // ------------------------------------------------------------------------------------------------- alerte : même origine

    private List<String> alerts() {
        return f.audit.events.stream().filter(e -> e.type() == AuditEventType.SAME_ORIGIN_ACTIVATION)
                .map(AuditEvent::resource).toList();
    }

    /** Active le compte depuis cette adresse, avec ce cookie de session joint (ou null) ; rend le statut. */
    private int activateFrom(String login, String code, String password, String address, String cookie) {
        api.refreshCookie = null;
        byte[] secret = secret(begin(login, code));
        api.clientIp = address;
        api.refreshCookie = cookie;
        int status = api.anonymous().post(END, claim(login, code).add("motDePasse", password).add("totp", totp(secret))
                .build().toString()).status();
        api.refreshCookie = null;
        return status;
    }

    @Test
    @DisplayName("Compte activé depuis l'adresse de l'administrateur : alerte pour le responsable sécurité, adresse jamais en clair")
    void sameAddressRaisesAnAlert() {
        String address = "203.0.113.40";
        api.clientIp = address;
        JsonObject bob = newAccount("bob-h1");
        api.clientIp = address;
        JsonObject carol = newAccount("carol-h1");
        String id = bob.getJsonObject("compte").getString("id");
        try (LogCapture log = new LogCapture()) {
            assertEquals(200, activateFrom("carol-h1", carol.getString("codeActivation"), f.randomPasswordText(),
                    "203.0.113.41", null));
            assertEquals(List.of(), alerts(), "autre adresse : aucune alerte");
            assertEquals(200, activateFrom("bob-h1", bob.getString("codeActivation"), f.randomPasswordText(), address, null));
            assertEquals(List.of(id + ".ip"), alerts());
            assertTrue(log.lines().stream().anyMatch(l -> l.contains("SAME_ORIGIN_ACTIVATION")));
            assertFalse(String.join("\n", log.lines()).contains(address));
        }
        AuditEvent alert = f.audit.events.getLast();
        assertEquals("ALERT_RAISED", tn.medimagetrust.common.audit.AuditChainFormat.chainType(alert));
        assertEquals("SAME_ORIGIN_ACTIVATION:" + id + ".ip",
                tn.medimagetrust.common.audit.AuditChainFormat.chainResource(alert));
        assertTrue(f.audit.events.stream().noneMatch(e -> String.valueOf(e).contains(address)));
    }

    @Test
    @DisplayName("L'adresse comparée est celle du dernier code émis : code renouvelé, second facteur et mot de passe réinitialisés")
    void addressOfTheLastCode() {
        JsonObject bob = newAccount("bob-h1");
        UUID id = UUID.fromString(bob.getJsonObject("compte").getString("id"));
        String password = f.randomPasswordText();
        api.clientIp = "203.0.113.50";
        String code = api.as(f.tenant, admin.id(), Roles.ADMINISTRATEUR)
                .post("/admin/comptes/" + id + "/activation", null).json().getString("codeActivation");
        assertEquals(200, activateFrom("bob-h1", code, password, "203.0.113.50", null));
        f.clock.advance(Duration.ofSeconds(30));
        api.clientIp = "203.0.113.51";
        assertEquals(200, activateFrom("bob-h1", reset(id), password, "203.0.113.51", null));
        f.clock.advance(Duration.ofSeconds(30));
        api.clientIp = "203.0.113.52";
        assertEquals(200, activateFrom("bob-h1", forget(id), f.randomPasswordText(), "203.0.113.52", null));
        assertEquals(List.of(id + ".ip", id + ".ip", id + ".ip"), alerts());
    }

    @Test
    @DisplayName("Navigateur qui porte une session de l'administrateur : alerte, même depuis une autre adresse ; session d'un autre "
            + "compte ou cookie illisible : aucune")
    void sameSessionRaisesAnAlert() {
        IamFixture.TestAccount alice = f.createAccount("alice-h1", List.of(Roles.CLINICIEN));
        String mine = session(admin).cookie();
        String hers = session(alice).cookie();
        List<String> expected = new java.util.ArrayList<>();
        int n = 0;
        for (String cookie : new String[] {hers, "illisible", mine}) {
            String login = "nouveau-" + n++;
            JsonObject created = newAccount(login);
            assertEquals(200, activateFrom(login, created.getString("codeActivation"), f.randomPasswordText(),
                    "203.0.113.6" + n, cookie));
            if (cookie.equals(mine)) {
                expected.add(created.getJsonObject("compte").getString("id") + ".ses");
            }
            assertEquals(expected, alerts(), login);
        }
    }

    @Test
    @DisplayName("Alerte impossible à écrire : activation refusée (503), jamais muette")
    void alertFirst() {
        api.clientIp = "203.0.113.70";
        String code = newAccount("bob-h1").getString("codeActivation");
        f.audit.failOn = AuditEventType.SAME_ORIGIN_ACTIVATION;
        assertEquals(503, activateFrom("bob-h1", code, f.randomPasswordText(), "203.0.113.70", null));
        assertFalse(f.store.findAccountByLogin(f.tenant, "bob-h1").orElseThrow().activated());
        f.audit.failOn = null;
        assertEquals(200, activateFrom("bob-h1", code, f.randomPasswordText(), "203.0.113.70", null));
        assertEquals(1, alerts().size());
    }
}
