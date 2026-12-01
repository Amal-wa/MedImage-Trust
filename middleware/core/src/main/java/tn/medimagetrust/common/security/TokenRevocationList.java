package tn.medimagetrust.common.security;

import java.time.Instant;

/**
 * Liste des jetons d'accès révoqués, par {@code jti}, conservés jusqu'à leur expiration.
 *
 * <p>Aucune implémentation en mémoire n'existe dans le code de production : l'implémentation PostgreSQL vient au
 * prompt 13. Tant qu'aucune implémentation n'est disponible, {@link AuthenticationFilter} refuse toute requête
 * authentifiée (échec fermé).</p>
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
