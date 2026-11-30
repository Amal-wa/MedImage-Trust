package tn.medimagetrust.common.security;

import java.security.PublicKey;
import java.util.Optional;

/** Recherche de la clé publique de vérification des jetons par son identifiant {@code k4.pid}. */
@FunctionalInterface
public interface PublicKeyResolver {

    /**
     * Clé d'identifiant {@code kid}.
     *
     * @return vide si la clé est inconnue ou si le jeu de clés n'est pas disponible (le jeton est alors refusé)
     */
    Optional<PublicKey> resolve(String kid);
}
