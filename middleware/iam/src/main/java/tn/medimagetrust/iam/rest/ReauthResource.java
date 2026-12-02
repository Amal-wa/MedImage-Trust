package tn.medimagetrust.iam.rest;

import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.token.AccessTokenClaims;
import tn.medimagetrust.iam.IamComponents;
import tn.medimagetrust.iam.oauth.OAuthError;
import tn.medimagetrust.iam.oauth.OAuthService;

import java.time.Clock;
import java.util.Optional;

/**
 * {@code POST /reauth} : mot de passe (en clair sous TLS) et code TOTP (ou de secours) du compte du jeton
 * présenté, puis nouveau jeton d'accès avec {@code auth_time} à jour (pour {@code @RequireRecentAuth}) ; l'ancien jeton est révoqué.
 * Même réponse générique pour toute erreur d'identification.
 */
@Path("/reauth")
@RolesAllowed({Roles.CLINICIEN, Roles.SPECIALISTE, Roles.CHERCHEUR, Roles.RESPONSABLE_SECURITE, Roles.ADMINISTRATEUR})
public class ReauthResource {

    @Inject
    IamComponents components;

    private final Clock clock;

    /** Ressource CDI. */
    public ReauthResource() {
        this.clock = Clock.systemUTC();
    }

    /** Ressource sur un assemblage donné (tests sans serveur). */
    public ReauthResource(IamComponents components, Clock clock) {
        this.components = components;
        this.clock = clock;
    }

    @POST
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed({Roles.CLINICIEN, Roles.SPECIALISTE, Roles.CHERCHEUR, Roles.RESPONSABLE_SECURITE,
        Roles.ADMINISTRATEUR})
    public Response reauth(MultivaluedMap<String, String> form, @Context HttpHeaders headers,
                           @Context HttpServletRequest request) {
        Optional<IamComponents.Services> s = components.services();
        if (s.isEmpty()) {
            return HttpSupport.unavailable();
        }
        try {
            Optional<AccessTokenClaims> current = s.get().oauth().verifyIamToken(HttpSupport.bearer(headers));
            if (current.isEmpty()) {
                return HttpSupport.error(OAuthError.ACCESS_DENIED);
            }
            OAuthService.TokenResult r = s.get().oauth().reauthenticate(current.get(),
                    HttpSupport.param(form, "password"), HttpSupport.param(form, "totp"),
                    HttpSupport.param(form, "recovery_code"), HttpSupport.clientIp(request, s.get().settings()));
            return switch (r) {
                case OAuthService.TokenResult.Issued i -> HttpSupport.tokens(i.tokens(), s.get().settings(),
                        clock.instant());
                case OAuthService.TokenResult.Error e -> HttpSupport.error(e.error());
                case OAuthService.TokenResult.Throttled t -> HttpSupport.tooManyRequests(t.retryAfter());
            };
        } catch (IllegalArgumentException e) {
            return HttpSupport.error(OAuthError.INVALID_REQUEST);
        } catch (RuntimeException e) {
            return HttpSupport.unavailable();
        }
    }
}
