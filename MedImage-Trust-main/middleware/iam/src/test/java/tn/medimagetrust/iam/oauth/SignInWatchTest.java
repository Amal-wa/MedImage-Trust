package tn.medimagetrust.iam.oauth;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.iam.password.PasswordHasher;
import tn.medimagetrust.iam.testsupport.IamFixture;
import tn.medimagetrust.iam.throttle.ThrottleStore;

import java.util.List;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Ce que la connexion signale pour les alertes. Les compteurs et les alertes sont en base : {@code SignInAlertsPostgresTest}.
 */
@Tag("SEC02")
@DisplayName("Connexion : un signalement par essai, le même pour toute cause ; panne des alertes")
class SignInWatchTest {

    private final IamFixture f = new IamFixture(new PasswordHasher.Params(1024, 1, 1));
    private final IamFixture.TestAccount alice = f.createAccount("alice-h1", List.of(Roles.CLINICIEN));
    private final LoginService login = new LoginService(f.store, f.hasher, f.cipher, f.throttle,
            () -> java.util.Optional.of(f.audit), f.clock);

    private LoginService.Result attempt(String tenant, String name, String password, String totp, String ip) {
        return login.login(tenant, name, password, totp, null, ip);
    }

    @Test
    @DisplayName("Mot de passe faux, compte ou établissement inconnu, longueur, compte désactivé : exactement un signalement compté")
    void oneSignalWhateverTheCause() {
        String tenant = f.tenant.toString();
        IamFixture.TestAccount off = f.createAccount("off-h1", List.of(Roles.CLINICIEN));
        f.store.setDisabled(f.tenant, off.id(), true, f.clock.instant());
        attempt(tenant, alice.login(), f.randomPasswordText(), "123456", "192.0.2.1");
        attempt(tenant, "inconnu-h1", f.randomPasswordText(), "123456", "192.0.2.2");
        attempt(UUID.randomUUID().toString(), alice.login(), f.randomPasswordText(), "123456", "192.0.2.3");
        attempt(null, alice.login(), f.randomPasswordText(), "123456", "192.0.2.4");
        attempt(tenant, alice.login(), "court", "123456", "192.0.2.5");
        attempt(tenant, off.login(), off.passwordText(), f.totpNow(off), "192.0.2.6");
        assertEquals(6, f.throttle.refusals.size());
        assertTrue(f.throttle.refusals.stream().allMatch(ThrottleStore.Refusal::counted));
        assertEquals(List.of(), f.throttle.successes);
        assertEquals(alice.id().toString(), f.throttle.refusals.getFirst().account());
        assertFalse(f.throttle.refusals.getFirst().toString().contains(alice.login()), "rien de lisible dans un journal");
    }

    @Test
    @DisplayName("Origine ralentie : signalée sans être comptée, aucun compteur par identifiant ne peut naître")
    void throttledOriginIsNotCounted() {
        for (int i = 0; i < 5; i++) {
            attempt(f.tenant.toString(), "nom-" + i, f.randomPasswordText(), "123456", "192.0.2.9");
        }
        assertInstanceOf(LoginService.Result.IpThrottled.class,
                attempt(f.tenant.toString(), "nom-6", f.randomPasswordText(), "123456", "192.0.2.9"));
        assertEquals(6, f.throttle.refusals.size());
        assertFalse(f.throttle.refusals.getLast().counted());
    }

    @Test
    @DisplayName("Ré-authentification refusée : comptée avec les connexions du même compte")
    void reauthenticationSharesTheCounter() {
        login.reauthenticate(f.tenant, alice.id(), f.randomPasswordText(), "123456", null, "192.0.2.1");
        assertEquals(alice.login(), f.throttle.refusals.getFirst().login());
        assertInstanceOf(LoginService.Result.Success.class, attempt(f.tenant.toString(), alice.login(),
                alice.passwordText(), f.totpNow(alice), "192.0.2.1"));
        assertEquals(List.of(f.tenant + "/" + alice.login()), f.throttle.successes);
    }

    @Test
    @DisplayName("Refus au-delà du plafond : même réponse, aucune entrée de plus au journal")
    void beyondTheBudget() {
        f.throttle.written = false;
        assertInstanceOf(LoginService.Result.Refused.class,
                attempt(f.tenant.toString(), alice.login(), f.randomPasswordText(), "123456", "192.0.2.1"));
        assertEquals(List.of(), f.audit.events);
    }

    @Test
    @DisplayName("Compteurs d'alerte en panne : un refus reste le même refus, au journal ; une réussite n'est pas accordée")
    void watchDown() {
        f.throttle.watchDown = true;
        assertInstanceOf(LoginService.Result.Refused.class,
                attempt(f.tenant.toString(), alice.login(), f.randomPasswordText(), "123456", "192.0.2.1"));
        assertEquals(AuditEventType.LOGIN_REFUSED, f.audit.events.getLast().type());
        assertInstanceOf(LoginService.Result.Unavailable.class, attempt(f.tenant.toString(), alice.login(),
                alice.passwordText(), f.totpNow(alice), "192.0.2.1"));
    }
}
