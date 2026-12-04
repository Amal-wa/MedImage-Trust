package tn.medimagetrust.common.security;

import java.time.Instant;

/**
 * Liste des jetons d'accès révoqués, par {@code jti}, conservés jusqu'à leur expiration.
 *
 * <p>Implémentation de production : {@link RepositoryTokenRevocationList} (PostgreSQL, table {@code revoked_token}) ;
 * aucune implémentation en mémoire dans le code de production. Liste illisible : jeton refusé (échec fermé).</p>
 */
public interface TokenRevocationList {

    /**
     * @return vrai si le jeton est révoqué
     * @throws RuntimeException si la liste n'est pas lisible : le jeton est alors refusé
     */
    boolean isRevoked(String jti);

    /** Révoque le jeton jusqu'à son expiration {@code exp}. */
    void revoke(String jti, Instant exp);
}
