package tn.medimagetrust.api.keys;

import tn.medimagetrust.api.data.KeyRepository;
import tn.medimagetrust.api.data.KeyRepository.PlatformKek;
import tn.medimagetrust.api.data.KeyRepository_;
import tn.medimagetrust.api.keys.ServiceNotConfiguredException.Missing;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.common.tenant.TenantIds;
import tn.medimagetrust.crypto.KeyProvider;

import javax.crypto.SecretKey;
import java.util.List;
import java.util.Objects;

/**
 * KEK de la plateforme : numéros dans {@code platform_kek}, octets dans {@link KekStore}. Elle ne sert qu'à ancrer les
 * chaînes d'audit sans clé d'établissement ; un kid d'établissement est inconnu ici, et l'inverse aussi
 * ({@link TenantKeyProvider}). Un objet par opération : les numéros sont lus une seule fois.
 */
public final class PlatformKeyProvider implements KeyProvider {

    private final DataSessions sessions;
    private final KekStore store;
    private List<PlatformKek> rows;

    public PlatformKeyProvider(DataSessions sessions, KekStore store) {
        this.sessions = Objects.requireNonNull(sessions, "sessions");
        this.store = Objects.requireNonNull(store, "magasin");
    }

    @Override
    public int activeKid() {
        return rows().stream().filter(PlatformKek::active).findFirst()
                .orElseThrow(() -> new ServiceNotConfiguredException(Missing.PLATFORM_KEK)).kid();
    }

    @Override
    public SecretKey kek(int kid) {
        if (!knows(kid)) {
            throw new IllegalArgumentException("kid inconnu");
        }
        return store.kek(kid).orElseThrow(() -> new ServiceNotConfiguredException(Missing.STORED_KEK));
    }

    /** Vrai si ce kid, actif ou retiré, est celui d'une KEK de la plateforme. */
    public boolean knows(int kid) {
        return rows().stream().anyMatch(row -> row.kid() == kid);
    }

    private synchronized List<PlatformKek> rows() {
        if (rows == null) {
            rows = sessions.inTransaction(TenantIds.PLATFORM, s -> {
                KeyRepository keys = new KeyRepository_(s);
                return keys.platformKeks();
            });
        }
        return rows;
    }

    /** N'imprime aucun octet de clé. */
    @Override
    public String toString() {
        return "PlatformKeyProvider[contenu masqué]";
    }
}
