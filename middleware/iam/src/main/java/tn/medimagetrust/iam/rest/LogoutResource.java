package tn.medimagetrust.iam.rest;

import jakarta.annotation.security.PermitAll;
import jakarta.inject.Inject;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import tn.medimagetrust.iam.IamComponents;

/**
 * {@code POST /logout} : révoque le {@code jti} du jeton d'accès présenté et la famille de rafraîchissement, efface
 * {@code __Host-mit-refresh} et {@code __Secure-Fgp}, émet {@code TOKEN_REVOKED} (chaîne : {@code LOGOUT}).
 * {@code Origin} de la liste blanche exigée (anti-CSRF). Après déconnexion, le même jeton donne 401 sur api.
 */
@Path("/logout")
@PermitAll
public class LogoutResource {

    @Inject
    IamComponents components;

    /** Ressource CDI. */
    public LogoutResource() {
    }

    /** Ressource sur un assemblage donné (tests sans serveur). */
    public LogoutResource(IamComponents components) {
        this.components = components;
    }

    @POST
    @Produces(MediaType.APPLICATION_JSON)
    @PermitAll
    public Response logout(@Context HttpHeaders headers) {
        return OAuthResource.logout(components, headers);
    }
}
