package tn.medimagetrust.common.security;

import java.time.Instant;
import java.util.UUID;

/**
 * Usage unique des jetons sans état d'iam (code d'autorisation, jeton de rafraîchissement) : leur {@code jti} est
 * inscrit, au premier usage, dans la même liste que les révocations ({@code revoked_token}), jusqu'à son expiration.
 * C'est la seule donnée que le serveur garde pour eux.
 *
 * <p>Implémentation de production : {@link RepositoryTokenRevocationList}. Échec fermé : liste injoignable ou
 * {@code jti} mal formé, exception (l'opération est refusée).</p>
 */
public interface UsedTokenList {

    /**
     * Inscrit le {@code jti} s'il ne l'est pas encore, de façon atomique : de deux requêtes simultanées avec le même
     * {@code jti}, une seule obtient vrai.
     *
     * @param tenant tenant du jeton ({@code tid} authentifié du code ou du jeton de rafraîchissement)
     * @param jti identifiant du jeton présenté
     * @param exp instant jusqu'auquel l'inscription est gardée (expiration du jeton)
     * @return vrai au premier usage ; faux si le {@code jti} était déjà inscrit (rejeu, ou jeton révoqué)
     * @throws RuntimeException liste injoignable : l'appelant refuse
     */
    boolean markUsed(UUID tenant, String jti, Instant exp);
}
