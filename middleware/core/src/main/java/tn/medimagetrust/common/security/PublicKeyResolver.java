package tn.medimagetrust.common.security;

import java.security.PublicKey;
import java.util.Optional;

/**
 * Recherche de la clé publique de vérification des jetons par son identifiant PASERK {@code k4.pid} ({@code paserkId},
 * champ {@code kid} du pied). À ne pas confondre avec le kid de 16 bits de crypto ({@code tn.medimagetrust.crypto.Kid},
 * charge W, jeton S).
 */
@FunctionalInterface
public interface PublicKeyResolver {

    /**
     * Clé d'identifiant PASERK {@code paserkId}.
     *
     * @return vide si la clé est inconnue ou si le jeu de clés n'est pas disponible (le jeton est alors refusé)
     */
    Optional<PublicKey> resolve(String paserkId);
}
