package tn.medimagetrust.common.security;

import java.time.Instant;
import java.util.UUID;

/**
 * Liste des jetons d'accès révoqués, par {@code jti}, conservés jusqu'à leur expiration. <b>Une liste par tenant</b> :
 * chaque opération désigne le tenant ({@code tid} du jeton) ; une révocation dans un tenant n'en touche aucun autre.
 *
 * <p>Implémentation de production : {@link RepositoryTokenRevocationList} (PostgreSQL, table {@code revoked_token}) ;
 * aucune implémentation en mémoire dans le code de production. Liste illisible : jeton refusé (échec fermé).</p>
 */
public interface TokenRevocationList {

    /**
     * @return vrai si le jeton est révoqué
     * @throws RuntimeException si la liste n'est pas lisible : le jeton est alors refusé
     */
    boolean isRevoked(UUID tenant, String jti);

    /** Révoque le jeton du tenant donné jusqu'à son expiration {@code exp}. */
    void revoke(UUID tenant, String jti, Instant exp);
}
