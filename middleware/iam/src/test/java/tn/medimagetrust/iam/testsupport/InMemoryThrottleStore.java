package tn.medimagetrust.iam.testsupport;

import tn.medimagetrust.iam.throttle.ThrottlePolicy;
import tn.medimagetrust.iam.throttle.ThrottleStore;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

/**
 * {@link ThrottleStore} en mémoire (sources de test seulement), mêmes règles que {@code RepositoryThrottleStore} :
 * chaque échec est lu, calculé et écrit atomiquement ({@link ConcurrentHashMap#merge}). Partagé entre deux instances
 * d'iam, il joue le rôle de la table {@code login_throttle} commune.
 */
public final class InMemoryThrottleStore implements ThrottleStore {

    private final Map<String, ThrottlePolicy.State> states = new ConcurrentHashMap<>();

    /** Refus et réussites signalés pour les alertes, dans l'ordre. Les alertes elles-mêmes : {@code SignInAlertsPostgresTest}. */
    public final List<Refusal> refusals = new CopyOnWriteArrayList<>();
    public final List<String> successes = new CopyOnWriteArrayList<>();
    /** Panne simulée des compteurs d'alerte. */
    public volatile boolean watchDown;
    /** Réponse de {@link #refused} : le refus s'écrit un par un au journal. */
    public volatile boolean written = true;

    private static String key(Scope scope, String key) {
        return scope.name() + ":" + (key == null ? "" : key);
    }

    @Override
    public Optional<Duration> waitRemaining(Scope scope, String key, Instant now) {
        return ThrottlePolicy.waitRemaining(states.getOrDefault(key(scope, key), ThrottlePolicy.State.CLEAR), now);
    }

    @Override
    public void failure(Scope scope, String key, Instant now) {
        states.compute(key(scope, key), (k, s) -> ThrottlePolicy.onFailure(
                s == null ? ThrottlePolicy.State.CLEAR : s, now));
    }

    @Override
    public boolean takeAttempt(Scope scope, String key, Instant now) {
        boolean[] taken = new boolean[1];
        states.compute(key(scope, key), (k, s) -> {
            ThrottlePolicy.State state = s == null ? ThrottlePolicy.State.CLEAR : s;
            taken[0] = ThrottlePolicy.waitRemaining(state, now).isEmpty();
            return taken[0] ? ThrottlePolicy.onFailure(state, now) : state;
        });
        return taken[0];
    }

    @Override
    public void success(Scope scope, String key) {
        states.remove(key(scope, key));
    }

    @Override
    public boolean refused(Refusal refusal, Instant now) {
        if (watchDown) {
            throw new IllegalStateException("compteurs d'alerte indisponibles");
        }
        refusals.add(refusal);
        return written;
    }

    @Override
    public void succeeded(UUID tenant, String login, String account, String origin, Instant now) {
        if (watchDown) {
            throw new IllegalStateException("compteurs d'alerte indisponibles");
        }
        successes.add(tenant + "/" + login);
    }

    /** Pseudonyme de test : début du SHA-256 de « portée:valeur » (comme le HMAC réel, jamais la valeur). */
    @Override
    public String pseudonym(Scope scope, String value) {
        try {
            byte[] h = java.security.MessageDigest.getInstance("SHA-256")
                    .digest(key(scope, value).getBytes(java.nio.charset.StandardCharsets.UTF_8));
            return java.util.HexFormat.of().formatHex(h, 0, 8);
        } catch (java.security.NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** État d'une clé (tests). */
    public ThrottlePolicy.State state(Scope scope, String key) {
        return states.getOrDefault(key(scope, key), ThrottlePolicy.State.CLEAR);
    }
}
