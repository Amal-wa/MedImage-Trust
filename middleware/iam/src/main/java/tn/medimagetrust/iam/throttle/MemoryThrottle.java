package tn.medimagetrust.iam.throttle;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Ralentissement en mémoire, par clé : adresse IP, ou condensat d'un identifiant de connexion inconnu (un compte
 * inexistant suit le même chemin et les mêmes attentes qu'un compte existant). Même règle que les compteurs en base
 * ({@link ThrottlePolicy}).
 *
 * <p>Mémoire bornée : au-delà de {@value #MAX_ENTRIES} clés, les entrées sans attente ni fenêtre en cours sont
 * retirées ; si cela ne suffit pas, toute nouvelle clé est traitée comme en attente (échec fermé plutôt que
 * croissance sans fin). En grappe, chaque nœud a ses compteurs : le dossier ne demande qu'un nœud (écart documenté).</p>
 */
public final class MemoryThrottle {

    static final int MAX_ENTRIES = 100_000;

    private final Map<String, ThrottlePolicy.State> states = new ConcurrentHashMap<>();

    /** Attente restante pour la clé, ou vide. */
    public Optional<Duration> waitRemaining(String key, Instant now) {
        ThrottlePolicy.State s = states.get(key);
        if (s == null) {
            if (states.size() >= MAX_ENTRIES && !sweep(now)) {
                return Optional.of(ThrottlePolicy.FIRST_WAIT);
            }
            return Optional.empty();
        }
        return ThrottlePolicy.waitRemaining(s, now);
    }

    /** Enregistre un échec. */
    public void failure(String key, Instant now) {
        states.compute(key, (k, s) -> ThrottlePolicy.onFailure(s == null ? ThrottlePolicy.State.CLEAR : s, now));
    }

    /** Enregistre un succès : la clé est oubliée. */
    public void success(String key) {
        states.remove(key);
    }

    /** Retire les entrées inactives ; vrai s'il reste de la place. */
    private boolean sweep(Instant now) {
        states.entrySet().removeIf(e -> {
            ThrottlePolicy.State s = e.getValue();
            boolean waiting = s.lockedUntil() != null && now.isBefore(s.lockedUntil());
            boolean counting = s.windowStart() != null && now.isBefore(s.windowStart().plus(ThrottlePolicy.WINDOW));
            return !waiting && !counting;
        });
        return states.size() < MAX_ENTRIES;
    }
}
