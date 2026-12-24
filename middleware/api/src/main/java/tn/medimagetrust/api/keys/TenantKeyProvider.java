package tn.medimagetrust.api.keys;

import tn.medimagetrust.api.data.KekKeyRow;
import tn.medimagetrust.api.keys.ServiceNotConfiguredException.Missing;
import tn.medimagetrust.api.data.KeyRepository;
import tn.medimagetrust.api.data.KeyRepository_;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.crypto.KeyProvider;

import javax.crypto.SecretKey;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Function;

/**
 * KEK d'un seul établissement : numéros dans {@code kek_key} (filtrée par tenant, RLS), octets dans {@link KekStore}.
 *
 * <p>Le kid d'un autre établissement est refusé comme un kid inconnu, même si le magasin commun contient sa KEK. Un
 * objet par tenant et par opération : il garde les kid déjà vérifiés, jamais une réponse négative.</p>
 */
public final class TenantKeyProvider implements KeyProvider {

    private final DataSessions sessions;
    private final UUID tenant;
    private final KekStore store;
    private final Map<Integer, SecretKey> verified = new ConcurrentHashMap<>();

    public TenantKeyProvider(DataSessions sessions, UUID tenant, KekStore store) {
        this.sessions = Objects.requireNonNull(sessions, "sessions");
        this.tenant = Objects.requireNonNull(tenant, "tenant");
        this.store = Objects.requireNonNull(store, "magasin");
    }

    @Override
    public int activeKid() {
        return row(KeyRepository::activeKek)
                .orElseThrow(() -> new ServiceNotConfiguredException(Missing.ACTIVE_KEK)).kid;
    }

    @Override
    public SecretKey kek(int kid) {
        SecretKey known = verified.get(kid);
        if (known != null) {
            return known;
        }
        if (kid < 0 || kid > 65_535 || row(r -> r.kek(kid)).isEmpty()) {
            throw new IllegalArgumentException("kid inconnu");
        }
        // Kid enregistré mais absent du magasin : panne de configuration (restauration à faire), pas une fausse copie.
        SecretKey key = store.kek(kid)
                .orElseThrow(() -> new ServiceNotConfiguredException(Missing.STORED_KEK));
        verified.put(kid, key);
        return key;
    }

    private Optional<KekKeyRow> row(Function<KeyRepository, Optional<KekKeyRow>> query) {
        return sessions.inTransaction(tenant, s -> query.apply(new KeyRepository_(s)));
    }

    /** N'imprime ni tenant ni octet de clé. */
    @Override
    public String toString() {
        return "TenantKeyProvider[contenu masqué]";
    }
}
