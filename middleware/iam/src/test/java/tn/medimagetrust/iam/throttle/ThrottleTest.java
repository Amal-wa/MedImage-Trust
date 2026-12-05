package tn.medimagetrust.iam.throttle;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.iam.testsupport.InMemoryThrottleStore;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Tag("SEC02")
@DisplayName("Ralentissement : 5 échecs en 5 min → 1 min, doublée jusqu'à 15 min ; adresse de la connexion")
class ThrottleTest {

    private static final Instant T0 = Instant.parse("2026-12-01T10:00:00Z");

    @Test
    @DisplayName("4 échecs : aucune attente ; 5e : 1 min ; séries suivantes : 2, 4, 8, puis 15 min au plus")
    void progression() {
        ThrottlePolicy.State s = ThrottlePolicy.State.CLEAR;
        Instant t = T0;
        for (int i = 0; i < 4; i++) {
            s = ThrottlePolicy.onFailure(s, t);
            assertTrue(ThrottlePolicy.waitRemaining(s, t).isEmpty(), "échec " + (i + 1));
        }
        s = ThrottlePolicy.onFailure(s, t);
        assertEquals(Duration.ofMinutes(1), ThrottlePolicy.waitRemaining(s, t).orElseThrow(), "5e échec");
        for (long minutes : new long[] {2, 4, 8, 15, 15}) {
            t = s.lockedUntil();
            for (int i = 0; i < 4; i++) {
                s = ThrottlePolicy.onFailure(s, t);
                assertTrue(ThrottlePolicy.waitRemaining(s, t).isEmpty());
            }
            s = ThrottlePolicy.onFailure(s, t);
            assertEquals(Duration.ofMinutes(minutes), ThrottlePolicy.waitRemaining(s, t).orElseThrow());
        }
        assertEquals(ThrottlePolicy.State.CLEAR, ThrottlePolicy.onSuccess());
    }

    @Test
    @DisplayName("Échecs espacés de plus de 5 min : la fenêtre repart, aucune attente")
    void windowResets() {
        ThrottlePolicy.State s = ThrottlePolicy.State.CLEAR;
        Instant t = T0;
        for (int i = 0; i < 20; i++) {
            s = ThrottlePolicy.onFailure(s, t);
            assertTrue(ThrottlePolicy.waitRemaining(s, t).isEmpty());
            t = t.plus(Duration.ofMinutes(2));
            if (i % 4 == 3) {
                t = t.plus(Duration.ofMinutes(5));
            }
        }
    }

    @Test
    @DisplayName("Par adresse : une IP bloquée ne bloque pas les autres, ni le même texte dans l'autre portée ; "
            + "succès : la clé est remise à zéro")
    void sharedThrottleStore() {
        ThrottleStore m = new InMemoryThrottleStore();
        for (int i = 0; i < 5; i++) {
            m.failure(ThrottleStore.Scope.IP, "192.0.2.1", T0);
        }
        assertEquals(Duration.ofMinutes(1), m.waitRemaining(ThrottleStore.Scope.IP, "192.0.2.1", T0).orElseThrow());
        assertTrue(m.waitRemaining(ThrottleStore.Scope.IP, "192.0.2.2", T0).isEmpty(), "autre adresse");
        assertTrue(m.waitRemaining(ThrottleStore.Scope.LOGIN, "192.0.2.1", T0).isEmpty(), "autre portée");
        assertTrue(m.waitRemaining(ThrottleStore.Scope.IP, "192.0.2.1", T0.plus(Duration.ofSeconds(61))).isEmpty(),
                "attente écoulée");
        m.success(ThrottleStore.Scope.IP, "192.0.2.1");
        assertTrue(m.waitRemaining(ThrottleStore.Scope.IP, "192.0.2.1", T0).isEmpty());
    }

    @Test
    @DisplayName("Adresse : la connexion, jamais X-Forwarded-For sans mandataire de confiance déclaré")
    void clientAddress() {
        assertEquals("203.0.113.9", ClientAddress.resolve("203.0.113.9", List.of("198.51.100.1"), Set.of()));
        assertEquals("203.0.113.9", ClientAddress.resolve("203.0.113.9", List.of("198.51.100.1"),
                Set.of("10.0.0.1")), "connexion qui n'est pas un mandataire de confiance");
        assertEquals("198.51.100.7", ClientAddress.resolve("10.0.0.1", List.of("1.2.3.4, 198.51.100.7"),
                Set.of("10.0.0.1")), "adresse la plus à droite non mandataire");
        assertEquals("10.0.0.1", ClientAddress.resolve("10.0.0.1", List.of("<script>"), Set.of("10.0.0.1")),
                "chaîne mal formée ignorée");
        assertEquals("inconnue", ClientAddress.resolve(null, null, Set.of()));
    }
}
