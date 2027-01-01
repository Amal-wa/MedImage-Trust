package tn.medimagetrust.iam.cli;

import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.NewCookie;
import jakarta.ws.rs.core.Response;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.token.Base64Url;
import tn.medimagetrust.iam.mfa.Totp;
import tn.medimagetrust.iam.oauth.Pkce;
import tn.medimagetrust.iam.rest.OAuthResource;
import tn.medimagetrust.iam.testsupport.IamFixture;
import tn.medimagetrust.iam.testsupport.TestSupport;

import java.io.PrintWriter;
import java.io.StringWriter;
import java.net.URI;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Outil d'administration des comptes ({@link AccountAdmin}) contre les vrais points d'accès d'iam (sans serveur) :
 * désactivation (connexion, échange et rafraîchissement refusés, famille révoquée), réactivation, nouveau second
 * facteur (anciens codes refusés, première connexion par TOTP seulement), audit avant toute action.
 */
@DisplayName("AccountAdmin : désactiver, réactiver, renouveler le second facteur ; audit d'abord")
class AccountAdminTest {

    private static final AtomicInteger IP = new AtomicInteger(1);

    private IamFixture f;
    private OAuthResource oauth;
    private IamFixture.TestAccount alice;
    private StringWriter output;
    private PrintWriter out;

    @BeforeEach
    void setUp() {
        f = new IamFixture();
        oauth = new OAuthResource(f.components, f.clock);
        alice = f.createAccount("alice-h1", List.of(Roles.CLINICIEN));
        output = new StringWriter();
        out = new PrintWriter(output, true);
    }

    private static String freshIp() {
        int n = IP.getAndIncrement();
        return "198.18." + ((n >> 8) & 0xff) + "." + (n & 0xff);
    }

    private AccountAdmin.Options options(String command, String login) {
        return AccountAdmin.options(new String[] {command, "--jdbc-url", "jdbc:postgresql://localhost/medimage",
                "--db-user", "medimage_admin", "--tenant", f.tenant.toString(), "--login", login}).orElseThrow();
    }

    /** Connexion complète ; rend la réponse de /oauth/token, ou la redirection de refus. */
    private Response login(String login, String password, String totp, String recovery) {
        byte[] b = new byte[32];
        new SecureRandom().nextBytes(b);
        String verifier = Base64Url.encode(b);
        MultivaluedMap<String, String> form = TestSupport.form("response_type", "code", "client_id",
                IamFixture.CLIENT_ID, "redirect_uri", IamFixture.REDIRECT, "state", "etat-admin-0123456789",
                "code_challenge", Pkce.challengeOf(verifier), "code_challenge_method", "S256", "tenant",
                f.tenant.toString(), "username", login, "password", password, "totp", totp, "recovery_code", recovery);
        Response auth = oauth.authorize(form, TestSupport.connection(freshIp()));
        String location = auth.getHeaderString("Location");
        Matcher m = Pattern.compile("(?:^|&)code=([^&]+)").matcher(URI.create(location).getRawQuery());
        if (!m.find()) {
            return auth;
        }
        Response token = oauth.token(TestSupport.form("grant_type", "authorization_code", "client_id",
                IamFixture.CLIENT_ID, "code", m.group(1), "redirect_uri", IamFixture.REDIRECT, "code_verifier",
                verifier), TestSupport.headers());
        f.clock.advance(Duration.ofSeconds(30)); // pas TOTP suivant
        return token;
    }

    private Response refresh(String cookie) {
        return oauth.token(TestSupport.form("grant_type", "refresh_token", "client_id", IamFixture.CLIENT_ID),
                TestSupport.headers("Cookie", "__Host-mit-refresh=" + cookie, "Origin", IamFixture.ORIGIN));
    }

    private static String refreshCookie(Response r) {
        NewCookie c = r.getCookies().get("__Host-mit-refresh");
        assertTrue(c != null, "cookie de rafraîchissement");
        return c.getValue();
    }

    @Test
    @DisplayName("disable : audit d'abord ; connexion refusée (réponse générique) ; rafraîchissement refusé et famille "
            + "révoquée ; enable : la connexion revient")
    void disableAndEnable() {
        Response first = login(alice.login(), alice.passwordText(), f.totpNow(alice), null);
        assertEquals(200, first.getStatus());
        String cookie = refreshCookie(first);

        int events = f.audit.events.size();
        Optional<?> done = AccountAdmin.setDisabled(f.store, f.audit, f.clock, options("disable", alice.login()), true,
                out);
        assertTrue(done.isPresent(), output.toString());
        AuditEvent admin = f.audit.events.get(events);
        assertEquals(AuditEventType.ACCOUNT_ADMIN, admin.type());
        assertEquals("account_disabled", admin.reason());
        assertEquals(alice.id().toString(), admin.resource());
        assertTrue(f.store.findAccount(f.tenant, alice.id()).orElseThrow().disabled());

        Response refused = login(alice.login(), alice.passwordText(), f.totpNow(alice), null);
        assertEquals("access_denied", TestSupport.authorizeError(refused), "même refus générique");
        assertTrue(f.audit.events.stream().anyMatch(e -> e.type() == AuditEventType.LOGIN_REFUSED
                && "account_disabled".equals(e.reason())), "raison côté serveur");
        Response r = refresh(cookie);
        assertEquals(400, r.getStatus(), "rafraîchissement refusé");
        assertEquals("{\"error\":\"invalid_grant\"}", r.getEntity());

        assertTrue(AccountAdmin.setDisabled(f.store, f.audit, f.clock, options("enable", alice.login()), false, out)
                .isPresent());
        assertEquals("account_enabled", f.audit.events.getLast().reason());
        Response again = login(alice.login(), alice.passwordText(), f.totpNow(alice), null);
        assertEquals(200, again.getStatus(), "réactivé : connexion");
        assertEquals(400, refresh(cookie).getStatus(), "l'ancienne famille, révoquée, ne revient pas");
    }

    @Test
    @DisplayName("reset-mfa : anciens codes de secours et ancien secret refusés ; secret neuf non confirmé ; première "
            + "connexion par TOTP seulement")
    void resetMfa() {
        assertEquals(200, login(alice.login(), alice.passwordText(), f.totpNow(alice), null).getStatus());
        String oldRecovery = alice.recoveryCodes().get(2);
        int events = f.audit.events.size();
        AccountAdmin.NewSecondFactor fresh = AccountAdmin.resetMfa(f.store, f.audit, f.clock,
                options("reset-mfa", alice.login()), f.cipher, f.hasher, f.random, out).orElseThrow();
        assertEquals("mfa_reset", f.audit.events.get(events).reason());
        assertEquals(10, fresh.recoveryCodes().size());
        assertFalse(f.store.findAccount(f.tenant, alice.id()).orElseThrow().totpConfirmed(), "secret en attente");
        assertFalse(output.toString().contains(fresh.recoveryCodes().getFirst()), "rien d'affiché par la logique");

        String oldTotp = f.totpNow(alice);
        assertEquals("access_denied", TestSupport.authorizeError(login(alice.login(), alice.passwordText(), oldTotp,
                null)), "ancien secret refusé");
        assertEquals("access_denied", TestSupport.authorizeError(login(alice.login(), alice.passwordText(), null,
                fresh.recoveryCodes().getFirst())), "code de secours neuf refusé avant la première connexion TOTP");
        String newTotp = Totp.code(fresh.totpSecret(), Totp.step(f.clock.instant()));
        assertEquals(200, login(alice.login(), alice.passwordText(), newTotp, null).getStatus(), "TOTP neuf");
        assertTrue(f.store.findAccount(f.tenant, alice.id()).orElseThrow().totpConfirmed());
        assertEquals("access_denied", TestSupport.authorizeError(login(alice.login(), alice.passwordText(), null,
                oldRecovery)), "ancien code de secours refusé");
        assertEquals(200, login(alice.login(), alice.passwordText(), null, fresh.recoveryCodes().get(1)).getStatus(),
                "code de secours neuf accepté une fois le TOTP confirmé");
    }

    @Test
    @DisplayName("reset-mfa sur un compte jamais activé : refusé avec la raison, rien n'est changé ni audité")
    void resetMfaOfPendingAccount() {
        java.time.Instant now = f.clock.instant();
        assertTrue(f.store.createPendingAccount(f.tenant, "bob-h1", List.of(Roles.CLINICIEN), "H1",
                new tn.medimagetrust.iam.account.Activation(UUID.randomUUID(), UUID.randomUUID(),
                        tn.medimagetrust.iam.account.Activation.Purpose.CREATION, "condensat", alice.id(), now,
                        now.plus(Duration.ofHours(24)), null)));
        int events = f.audit.events.size();
        assertTrue(AccountAdmin.resetMfa(f.store, f.audit, f.clock, options("reset-mfa", "bob-h1"), f.cipher, f.hasher,
                f.random, out).isEmpty());
        assertTrue(output.toString().contains("Compte jamais activé"));
        assertEquals(events, f.audit.events.size());
        UUID bob = f.store.findAccountByLogin(f.tenant, "bob-h1").orElseThrow().id();
        assertEquals(1, f.store.openActivations(f.tenant, List.of(bob)).size(), "code toujours ouvert");
    }

    @Test
    @DisplayName("Compte ou tenant introuvable, audit impossible : rien n'est changé ; arguments refusés avec la raison")
    void refusals() {
        assertTrue(AccountAdmin.setDisabled(f.store, f.audit, f.clock, options("disable", "inconnu-h1"), true, out)
                .isEmpty());
        assertTrue(output.toString().contains("Compte introuvable dans le tenant"));
        f.audit.fail = true;
        assertTrue(AccountAdmin.setDisabled(f.store, f.audit, f.clock, options("disable", alice.login()), true, out)
                .isEmpty());
        assertFalse(f.store.findAccount(f.tenant, alice.id()).orElseThrow().disabled(), "audit impossible : inchangé");
        assertTrue(output.toString().contains("Audit impossible"));

        String tenant = f.tenant.toString();
        assertTrue(AccountAdmin.problems(new String[] {"supprimer"}).getFirst().startsWith("Commande attendue"));
        assertTrue(AccountAdmin.problems(new String[] {"disable", "--jdbc-url", "j", "--db-user", "u", "--tenant",
            tenant, "--login", "Alice"}).stream().anyMatch(p -> p.startsWith("Identifiant refusé")));
        assertTrue(AccountAdmin.problems(new String[] {"disable", "--jdbc-url", "j", "--db-user", "u", "--tenant",
            tenant.toUpperCase(java.util.Locale.ROOT), "--login", "alice-h1"}).stream()
                .anyMatch(p -> p.startsWith("Tenant refusé")));
        assertEquals(List.of(), AccountAdmin.problems(new String[] {"reset-mfa", "--jdbc-url", "j", "--db-user", "u",
            "--tenant", tenant, "--login", "alice-h1"}));
        assertNotEquals("cli:", AccountAdmin.actor());
        assertTrue(AccountAdmin.actor().matches(AuditEvent.ACTOR_REGEX));
    }

    @Test
    @DisplayName("Tenant inconnu : refus, rien n'est changé")
    void unknownTenant() {
        AccountAdmin.Options o = AccountAdmin.options(new String[] {"disable", "--jdbc-url", "j", "--db-user", "u",
            "--tenant", UUID.randomUUID().toString(), "--login", alice.login()}).orElseThrow();
        assertTrue(AccountAdmin.setDisabled(f.store, f.audit, f.clock, o, true, out).isEmpty());
        assertTrue(output.toString().contains("Tenant inconnu"));
    }
}
