package tn.medimagetrust.iam.store.data;

import jakarta.persistence.EntityManagerFactory;
import org.hibernate.StatelessSession;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.common.log.Correlation;
import tn.medimagetrust.common.tenant.TenantIds;
import tn.medimagetrust.iam.keys.SigningKeyProvider;
import tn.medimagetrust.iam.throttle.ThrottlePolicy;
import tn.medimagetrust.iam.throttle.ThrottleStore;

import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Function;
import java.util.function.Supplier;

/**
 * {@link ThrottleStore} sur PostgreSQL (table {@code login_throttle}) par le dépôt Jakarta Data {@link IamRepository}.
 *
 * <p><b>Atomique.</b> Un échec est enregistré dans une seule transaction : ligne créée si absente
 * ({@code insert … on conflict do nothing}), relue sous verrou ({@code for no key update}), nouvel état calculé par
 * {@link ThrottlePolicy#onFailure}, écrit. Une seconde transaction sur la même clé attend la première, puis relit l'état
 * qu'elle a écrit : deux échecs simultanés comptent pour deux, quelle que soit l'instance qui les reçoit.</p>
 *
 * <p><b>Clé.</b> HMAC-SHA256 de {@code "<portée>:<valeur>"} avec une clé secrète de 256 bits du magasin Elytron
 * ({@code mit-throttle-hmac}, {@link SigningKeyProvider#throttleKey()}) : l'adresse IP et l'identifiant ne sont jamais
 * écrits en clair. Pseudonymisation <b>par clé</b> : un SHA-256 simple d'une adresse IPv4 se renverse en parcourant les
 * 2<sup>32</sup> adresses en quelques minutes ; sans la clé, ce parcours ne mène à rien. Les lignes inactives sont en
 * plus purgées dès que leur fenêtre et leur attente sont passées ({@code iam_purge_expired}).</p>
 *
 * <p>Clé absente ou illisible : exception, donc connexion refusée (échec fermé).</p>
 *
 * <p><b>Tenant plateforme.</b> Tous les compteurs sont dans le tenant plateforme ({@link TenantIds#PLATFORM}) : un
 * compteur par adresse vaut pour tous les tenants, et un identifiant inconnu peut viser un tenant qui n'existe pas
 * (la valeur comptée inclut alors le tenant déclaré, voir {@code LoginService}).</p>
 *
 * <p>Toute erreur devient {@link RepositoryIamStore.IamStoreException} : la connexion est refusée (échec fermé).</p>
 */
public final class RepositoryThrottleStore implements ThrottleStore {

    private static final String HMAC = "HmacSHA256";

    private final DataSessions sessions;
    private final Supplier<SecretKey> key;

    /**
     * @param factory unité de persistance d'iam
     * @param key     clé HMAC-SHA256 de 256 bits ({@link SigningKeyProvider#throttleKey()}), lue à chaque opération
     *                (rotation du magasin prise en compte)
     */
    public RepositoryThrottleStore(Supplier<EntityManagerFactory> factory, Supplier<SecretKey> key) {
        this.sessions = new DataSessions(Objects.requireNonNull(factory, "factory"));
        this.key = Objects.requireNonNull(key, "key");
    }

    private <T> T tx(Function<IamRepository, T> work) {
        try {
            return sessions.inTransaction(TenantIds.PLATFORM,
                    (StatelessSession s) -> work.apply(new IamRepository_(s)));
        } catch (RuntimeException e) {
            throw new RepositoryIamStore.IamStoreException(e);
        }
    }

    @Override
    public String pseudonym(Scope scope, String value) {
        return HexFormat.of().formatHex(keyHash(scope, value), 0, 8);
    }

    @Override
    public Optional<Duration> waitRemaining(Scope scope, String key, Instant now) {
        byte[] hash = keyHash(scope, key);
        return tx(r -> r.throttle(hash).flatMap(e -> ThrottlePolicy.waitRemaining(state(e), now)));
    }

    @Override
    public void failure(Scope scope, String key, Instant now) {
        byte[] hash = keyHash(scope, key);
        tx(r -> {
            r.createThrottleIfAbsent(TenantIds.PLATFORM, hash, scope.name());
            LoginThrottleEntity e = r.lockedThrottle(hash).orElseThrow(IllegalStateException::new);
            ThrottlePolicy.State next = ThrottlePolicy.onFailure(state(e), now);
            return r.saveThrottle(hash, next.failedCount(), next.windowStart(), next.lockoutLevel(),
                    next.lockedUntil());
        });
    }

    @Override
    public boolean takeAttempt(Scope scope, String key, Instant now) {
        byte[] hash = keyHash(scope, key);
        return tx(r -> {
            r.createThrottleIfAbsent(TenantIds.PLATFORM, hash, scope.name());
            ThrottlePolicy.State state = state(r.lockedThrottle(hash).orElseThrow(IllegalStateException::new));
            if (ThrottlePolicy.waitRemaining(state, now).isPresent()) {
                return false;
            }
            ThrottlePolicy.State next = ThrottlePolicy.onFailure(state, now);
            r.saveThrottle(hash, next.failedCount(), next.windowStart(), next.lockoutLevel(), next.lockedUntil());
            return true;
        });
    }

    @Override
    public void success(Scope scope, String key) {
        byte[] hash = keyHash(scope, key);
        ThrottlePolicy.State clear = ThrottlePolicy.State.CLEAR;
        tx(r -> r.saveThrottle(hash, clear.failedCount(), clear.windowStart(), clear.lockoutLevel(),
                clear.lockedUntil()));
    }

    @Override
    public boolean refused(Refusal refusal, Instant now) {
        String account = refusal.tenant() + "/" + refusal.login();
        byte[] accountKey = keyHash(Scope.ACCOUNT, account);
        String subject = refusal.account() != null ? refusal.account()
                : "inconnu." + HexFormat.of().formatHex(accountKey, 0, 8);
        byte[] originKey = keyHash(Scope.IP, refusal.origin());
        return tx(r -> r.loginRefused(TenantIds.parse(refusal.tenant()).orElse(TenantIds.PLATFORM), accountKey, originKey, subject,
                "origine." + HexFormat.of().formatHex(originKey, 0, 8), refusal.counted(), Correlation.current(), now));
    }

    @Override
    public void succeeded(UUID tenant, String login, String account, String origin, Instant now) {
        byte[] accountKey = keyHash(Scope.ACCOUNT, tenant + "/" + login);
        byte[] originKey = keyHash(Scope.IP, origin);
        try {
            sessions.inTransaction(tenant, (StatelessSession s) -> {
                new IamRepository_(s).loginSucceeded(accountKey, originKey, account, Correlation.current(), now);
                return null;
            });
        } catch (RuntimeException e) {
            throw new RepositoryIamStore.IamStoreException(e);
        }
    }

    private static ThrottlePolicy.State state(LoginThrottleEntity e) {
        return new ThrottlePolicy.State(e.failedCount, e.windowStart, e.lockoutLevel, e.lockedUntil);
    }

    /** Clé de la ligne : clé HMAC lue maintenant ; absente ou illisible : exception (connexion refusée). */
    private byte[] keyHash(Scope scope, String value) {
        try {
            return keyHash(key.get(), scope, value);
        } catch (RuntimeException e) {
            throw new RepositoryIamStore.IamStoreException(e);
        }
    }

    /**
     * HMAC-SHA256 de {@code "<portée>:<valeur>"} (valeur absente : chaîne vide, compteur partagé, échec fermé).
     *
     * @throws IllegalStateException clé absente ou qui ne fait pas 32 octets
     */
    public static byte[] keyHash(SecretKey secret, Scope scope, String value) {
        byte[] raw = secret == null ? null : secret.getEncoded();
        if (raw == null || raw.length != 32) {
            throw new IllegalStateException("Clé HMAC de 256 bits attendue");
        }
        try {
            Mac mac = Mac.getInstance(HMAC);
            mac.init(new SecretKeySpec(raw, HMAC));
            return mac.doFinal((scope.name() + ":" + (value == null ? "" : value)).getBytes(StandardCharsets.UTF_8));
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 indisponible");
        } finally {
            Arrays.fill(raw, (byte) 0);
        }
    }
}
