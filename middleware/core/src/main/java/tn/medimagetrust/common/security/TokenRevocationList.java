package tn.medimagetrust.common.security;

import tn.medimagetrust.common.token.AccessTokenVerifier;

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

    /**
     * Sessions d'un compte. Un compte désactivé, ou dont les sessions ont été fermées (second facteur ou mot de passe
     * réinitialisé), n'a plus aucun jeton valable parmi ceux qui viennent d'une authentification antérieure, quelle que soit
     * leur famille.
     *
     * @param subject  {@code sub} du jeton
     * @param authTime instant de l'authentification dont le jeton est issu
     * @param rolesVersion version des rôles portée par le jeton ({@code roles_version}) ; null : jeton refusé
     * @return vrai si la session est fermée, si les rôles du compte ont changé depuis l'émission du jeton, si le compte est inconnu ou si l'état du compte n'est pas lisible
     */
    boolean isSessionClosed(UUID tenant, String subject, Instant authTime, Integer rolesVersion);

    /** Cette liste, vue par un vérificateur de jetons : lue dans le tenant du jeton. */
    default AccessTokenVerifier.Revocations forVerifier() {
        return new AccessTokenVerifier.Revocations() {
            @Override
            public boolean isRevoked(String tid, String id) {
                return TokenRevocationList.this.isRevoked(UUID.fromString(tid), id);
            }

            @Override
            public boolean isSessionClosed(String tid, String sub, Instant authTime, Integer rolesVersion) {
                return TokenRevocationList.this.isSessionClosed(UUID.fromString(tid), sub, authTime, rolesVersion);
            }
        };
    }

    /** Révoque le jeton du tenant donné jusqu'à son expiration {@code exp}. */
    void revoke(UUID tenant, String jti, Instant exp);
}
