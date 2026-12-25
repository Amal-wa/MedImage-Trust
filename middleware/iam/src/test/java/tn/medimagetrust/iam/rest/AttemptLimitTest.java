package tn.medimagetrust.iam.rest;

import jakarta.json.Json;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.SecurityContext;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.security.TokenSecurityContext;
import tn.medimagetrust.iam.mfa.Totp;
import tn.medimagetrust.iam.oauth.Pkce;
import tn.medimagetrust.iam.password.PasswordHasher;
import tn.medimagetrust.iam.testsupport.IamFixture;
import tn.medimagetrust.iam.testsupport.TestSupport;

import java.io.StringReader;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

/**
 * Essais de mot de passe et de code TOTP, par compte, sur chaque adresse qui en vérifie un pour une session ouverte. Chaque essai
 * vient d'une origine différente : seul le frein du compte est éprouvé. Mêmes règles sur PostgreSQL : {@code AttemptLimitPostgresTest}.
 */
@Tag("SEC02")
@DisplayName("Essais limités par compte : /reauth, /mfa/enroll, /mfa/confirm ; simultanés ; code TOTP à usage unique")
class AttemptLimitTest {

    private static final int BURST = 24;

    private final IamFixture f = new IamFixture(new PasswordHasher.Params(1024, 1, 1));
    /** Seconde instance d'iam, mêmes données. */
    private final IamFixture second = f.sibling();
    private final IamFixture.TestAccount alice = f.createAccount("alice-h1", List.of(Roles.CLINICIEN));
    private String access;
    private int origins;

    @BeforeEach
    void session() {
        access = token(login(f.totpNow(alice)));
        f.clock.advance(Duration.ofSeconds(30));
        f.audit.events.clear();
    }

    private synchronized String origin() {
        return "198.51.100." + ++origins;
    }

    private Response login(String totp) {
        String verifier = "v".repeat(43);
        Response r = new OAuthResource(f.components, f.clock).authorize(TestSupport.form("response_type", "code", "client_id",
                IamFixture.CLIENT_ID, "redirect_uri", IamFixture.REDIRECT, "state", "etat-" + UUID.randomUUID(), "code_challenge",
                Pkce.challengeOf(verifier), "code_challenge_method", "S256", "tenant", alice.tenant().toString(), "username",
                alice.login(), "password", alice.passwordText(), "totp", totp), TestSupport.connection(origin()));
        String code = TestSupport.locationParam(r, "code");
        return code == null ? r : new OAuthResource(f.components, f.clock).token(TestSupport.form("grant_type",
                "authorization_code", "client_id", IamFixture.CLIENT_ID, "code", code, "redirect_uri", IamFixture.REDIRECT,
                "code_verifier", verifier), TestSupport.headers());
    }

    private static String token(Response r) {
        assertEquals(200, r.getStatus());
        return Json.createReader(new StringReader((String) r.getEntity())).readObject().getString("access_token");
    }

    private Response reauth(IamFixture on, String password, String totp) {
        return new ReauthResource(on.components, f.clock).reauth(TestSupport.form("password", password, "totp", totp),
                TestSupport.headers("Authorization", "Bearer " + access, "Origin", IamFixture.ORIGIN),
                TestSupport.connection(origin()));
    }

    private SecurityContext who() {
        return new TokenSecurityContext(new MedImagePrincipal(alice.id().toString(), f.tenant, Set.of(Roles.CLINICIEN), "H1",
                f.clock.instant(), List.of("pwd", "otp"), UUID.randomUUID().toString()), true);
    }

    /** Secret en attente, tel que la personne le reçoit. */
    private byte[] enroll() {
        Response r = new MfaResource(f.components).enroll(who());
        assertEquals(200, r.getStatus());
        return f.cipher.open(alice.id(), f.store.findAccount(f.tenant, alice.id()).orElseThrow().totpPendingEnc());
    }

    private Response confirm(IamFixture on, String totp) {
        return new MfaResource(on.components).confirm(TestSupport.form("totp", totp), who());
    }

    private String now(byte[] secret) {
        return Totp.code(secret, Totp.step(f.clock.instant()));
    }

    /** Code faux, bien formé : ni le pas courant ni ses voisins. */
    private String wrong(byte[] secret) {
        long step = Totp.step(f.clock.instant());
        for (int i = 0; ; i++) {
            String code = "%06d".formatted(i);
            if (!Set.of(Totp.code(secret, step - 1), Totp.code(secret, step), Totp.code(secret, step + 1)).contains(code)) {
                return code;
            }
        }
    }

    private long reasons(String reason) {
        return List.copyOf(f.audit.events).stream().filter(e -> reason.equals(e.reason())).count();
    }

    /** Lance {@code BURST} essais ensemble, une moitié par instance ; rend le nombre de réponses 200. */
    private long together(java.util.function.Function<IamFixture, Response> attempt) throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(BURST);
        CountDownLatch go = new CountDownLatch(1);
        List<Future<Integer>> all = new ArrayList<>();
        for (int i = 0; i < BURST; i++) {
            IamFixture on = i % 2 == 0 ? f : second;
            all.add(pool.submit((Callable<Integer>) () -> {
                go.await();
                return attempt.apply(on).getStatus();
            }));
        }
        go.countDown();
        long ok = 0;
        for (Future<Integer> r : all) {
            ok += r.get() == 200 ? 1 : 0;
        }
        pool.shutdown();
        return ok;
    }

    // ------------------------------------------------------------------------------------------------- /reauth

    @Test
    @DisplayName("/reauth : cinq mots de passe faux, puis le bon est refusé pendant l'attente ; accepté ensuite")
    void reauthPassword() {
        for (int i = 0; i < 5; i++) {
            assertNotEquals(200, reauth(f, f.randomPasswordText(), f.totpNow(alice)).getStatus());
        }
        Response locked = reauth(second, alice.passwordText(), f.totpNow(alice));
        assertNotEquals(200, locked.getStatus());
        assertEquals(1, reasons("locked"));
        f.clock.advance(Duration.ofSeconds(61));
        assertEquals(200, reauth(f, alice.passwordText(), f.totpNow(alice)).getStatus());
    }

    @Test
    @DisplayName("/reauth : bon mot de passe et cinq codes TOTP faux, même frein ; il vaut aussi pour la connexion")
    void reauthTotp() {
        for (int i = 0; i < 5; i++) {
            assertNotEquals(200, reauth(f, alice.passwordText(), wrong(alice.totpSecret())).getStatus());
        }
        assertNotEquals(200, reauth(f, alice.passwordText(), f.totpNow(alice)).getStatus());
        assertNotEquals(200, login(f.totpNow(alice)).getStatus());
        assertEquals(2, reasons("locked"));
    }

    @Test
    @DisplayName("/reauth : essais simultanés sur deux instances, cinq vérifiés au plus")
    void reauthTogether() throws Exception {
        String code = wrong(alice.totpSecret());
        assertEquals(0, together(on -> reauth(on, alice.passwordText(), code)));
        assertEquals(5, reasons("bad_totp"));
        assertEquals(BURST - 5, reasons("locked"));
    }

    @Test
    @DisplayName("/reauth : un code TOTP ne sert qu'une fois, même présenté plusieurs fois ensemble ou déjà utilisé à la connexion")
    void reauthReplay() throws Exception {
        String code = f.totpNow(alice);
        assertEquals(1, together(on -> reauth(on, alice.passwordText(), code)));
        f.clock.advance(Duration.ofMinutes(16)); // plus aucune attente
        access = token(login(f.totpNow(alice)));
        assertNotEquals(200, reauth(f, alice.passwordText(), f.totpNow(alice)).getStatus());
        assertEquals("totp_replay", f.audit.events.getLast().reason());
    }

    // ------------------------------------------------------------------------------------------------- /mfa

    @Test
    @DisplayName("/mfa/confirm : cinq codes faux, puis le bon est refusé pendant l'attente ; accepté ensuite")
    void confirm() {
        byte[] secret = enroll();
        for (int i = 0; i < 5; i++) {
            assertNotEquals(200, confirm(f, wrong(secret)).getStatus());
        }
        assertNotEquals(200, confirm(second, now(secret)).getStatus());
        assertEquals(1, reasons("enroll_locked"));
        f.clock.advance(Duration.ofSeconds(61));
        assertEquals(200, confirm(f, now(secret)).getStatus());
    }

    @Test
    @DisplayName("/mfa/confirm : essais simultanés sur deux instances, cinq vérifiés au plus")
    void confirmTogether() throws Exception {
        String code = wrong(enroll());
        assertEquals(0, together(on -> confirm(on, code)));
        assertEquals(5, reasons("enroll_refused"));
        assertEquals(BURST - 5, reasons("enroll_locked"));
    }

    @Test
    @DisplayName("/mfa/enroll : un nouvel enrôlement ne remet pas les essais à zéro")
    void enrollKeepsTheCount() {
        for (int i = 0; i < 5; i++) {
            assertNotEquals(200, confirm(f, wrong(enroll())).getStatus());
        }
        assertNotEquals(200, confirm(f, now(enroll())).getStatus());
        assertEquals(1, reasons("enroll_locked"));
    }

    @Test
    @DisplayName("/mfa/confirm réussie : les essais de mot de passe du compte restent comptés")
    void confirmKeepsThePasswordCount() {
        for (int i = 0; i < 4; i++) {
            reauth(f, f.randomPasswordText(), "123456");
        }
        assertEquals(200, confirm(f, now(enroll())).getStatus());
        reauth(f, f.randomPasswordText(), "123456");
        assertNotEquals(200, reauth(f, alice.passwordText(), f.totpNow(alice)).getStatus());
        assertEquals(1, reasons("locked"));
    }

    @Test
    @DisplayName("/mfa/confirm : un code sert une fois, même présenté plusieurs fois ensemble ; ensuite refusé partout")
    void confirmReplay() throws Exception {
        byte[] secret = enroll();
        String code = now(secret);
        assertEquals(1, together(on -> confirm(on, code)));
        assertNotEquals(200, confirm(f, code).getStatus());
        assertNotEquals(200, reauth(f, alice.passwordText(), code).getStatus());
        assertEquals("totp_replay", f.audit.events.getLast().reason());
        assertNotEquals(200, login(code).getStatus());
    }
}
