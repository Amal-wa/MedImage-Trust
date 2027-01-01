package tn.medimagetrust.api.rest;

import jakarta.annotation.security.RolesAllowed;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.SecurityContext;
import tn.medimagetrust.common.error.JsonText;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.web.NoStore;

import java.util.stream.Collectors;

/**
 * {@code GET /api/whoami} : identité du jeton, pour la démonstration et le test de fumée du déploiement. Tous les rôles
 * y ont accès ; sans jeton valide, 401 en {@code application/problem+json}.
 *
 * <p>Ne renvoie que {@code {"sub":…,"roles":[…]}} : ni établissement, ni jti, ni dates.</p>
 */
@Path("/whoami")
@RolesAllowed({Roles.CLINICIEN, Roles.SPECIALISTE, Roles.CHERCHEUR, Roles.RESPONSABLE_SECURITE,
        Roles.ADMINISTRATEUR, Roles.SERVICE})
public class WhoAmIResource {

    @GET
    @Produces(MediaType.APPLICATION_JSON)
    @NoStore
    @RolesAllowed({Roles.CLINICIEN, Roles.SPECIALISTE, Roles.CHERCHEUR, Roles.RESPONSABLE_SECURITE,
            Roles.ADMINISTRATEUR, Roles.SERVICE})
    public String whoami(@Context SecurityContext securityContext) {
        if (!(securityContext.getUserPrincipal() instanceof MedImagePrincipal principal)) {
            // Inaccessible derrière @RolesAllowed ; refus par sûreté.
            throw new jakarta.ws.rs.NotAuthorizedException("Bearer");
        }
        String roles = principal.roles().stream().sorted().map(JsonText::quote).collect(Collectors.joining(","));
        return "{\"sub\":" + JsonText.quote(principal.sub()) + ",\"roles\":[" + roles + "]}";
    }
}
