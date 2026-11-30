package tn.medimagetrust.common.security;

import tn.medimagetrust.common.token.AccessTokenClaims;

import java.security.Principal;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

/**
 * Compte authentifié par un jeton d'accès vérifié.
 *
 * @param sub      identifiant pseudonyme (jamais un nom ni une adresse)
 * @param roles    rôles connus ({@link Roles#ALL}) présents dans le jeton
 * @param etab     établissement (null si absent du jeton)
 * @param authTime dernière authentification forte (null si absente)
 * @param amr      méthodes d'authentification
 * @param jti      identifiant du jeton (révocation à la déconnexion)
 */
public record MedImagePrincipal(String sub, Set<String> roles, String etab, Instant authTime, List<String> amr,
                                String jti) implements Principal {

    public MedImagePrincipal {
        Objects.requireNonNull(sub, "sub");
        roles = Set.copyOf(roles);
        amr = List.copyOf(amr);
    }

    /** Principal tiré de revendications déjà vérifiées ; les rôles inconnus sont écartés. */
    public static MedImagePrincipal of(AccessTokenClaims claims) {
        Set<String> known = new LinkedHashSet<>();
        for (String role : claims.roles()) {
            if (Roles.ALL.contains(role)) {
                known.add(role);
            }
        }
        return new MedImagePrincipal(claims.sub(), known, claims.etab(), claims.authTime(), claims.amr(),
                claims.jti());
    }

    @Override
    public String getName() {
        return sub;
    }

    /** Ne révèle que l'identifiant pseudonyme. */
    @Override
    public String toString() {
        return "MedImagePrincipal[" + sub + "]";
    }
}
