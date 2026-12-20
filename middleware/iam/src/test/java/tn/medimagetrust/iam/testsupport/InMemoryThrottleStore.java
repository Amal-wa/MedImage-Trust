package tn.medimagetrust.iam.testsupport;

import tn.medimagetrust.iam.throttle.ThrottlePolicy;
import tn.medimagetrust.iam.throttle.ThrottleStore;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

/**
 * {@link ThrottleStore} en mémoire (sources de test seulement), mêmes règles que {@code RepositoryThrottleStore} :
 * chaque échec est lu, calculé et écrit atomiquement ({@link ConcurrentHashMap#merge}). Partagé entre deux instances
 * d'iam, il joue le rôle de la table {@code login_throttle} commune.
 */
public final class InMemoryThrottleStore implements ThrottleStore {

    private final Map<String, ThrottlePolicy.State> states = new ConcurrentHashMap<>();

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
    public void success(Scope scope, String key) {
        states.remove(key(scope, key));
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
