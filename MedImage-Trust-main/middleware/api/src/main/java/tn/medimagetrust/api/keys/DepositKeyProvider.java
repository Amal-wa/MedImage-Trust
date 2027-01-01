package tn.medimagetrust.api.keys;

import tn.medimagetrust.api.keys.ServiceNotConfiguredException.Missing;
import tn.medimagetrust.crypto.KeyProvider;

import javax.crypto.SecretKey;
import java.util.Objects;

/**
 * Une seule KEK, celle du destinataire d'une émission permise : elle ne sert qu'à chiffrer la copie qu'il recevra.
 *
 * <p>Le kid vient de {@code deposit_targets()} (relation d'échange, flux et état des deux établissements contrôlés par la
 * base) et {@code deposit_reception()} le contrôle encore. Tout autre kid est refusé.</p>
 */
public final class DepositKeyProvider implements KeyProvider {

    private final int kid;
    private final SecretKey key;

    /** @throws ServiceNotConfiguredException KEK du destinataire absente du magasin */
    public DepositKeyProvider(int kid, KekStore store) {
        this.kid = kid;
        this.key = Objects.requireNonNull(store, "magasin").kek(kid)
                .orElseThrow(() -> new ServiceNotConfiguredException(Missing.RECIPIENT_KEK));
    }

    @Override
    public int activeKid() {
        return kid;
    }

    @Override
    public SecretKey kek(int wanted) {
        if (wanted != kid) {
            throw new IllegalArgumentException("kid inconnu");
        }
        return key;
    }

    /** N'imprime aucun octet de clé. */
    @Override
    public String toString() {
        return "DepositKeyProvider[contenu masqué]";
    }
}
