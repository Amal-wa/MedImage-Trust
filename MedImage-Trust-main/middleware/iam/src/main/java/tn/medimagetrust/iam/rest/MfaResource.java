package tn.medimagetrust.iam.rest;

import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.MultivaluedMap;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.SecurityContext;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.RequireRecentAuth;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.iam.IamComponents;
import tn.medimagetrust.iam.oauth.OAuthError;

import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Enrôlement TOTP d'un compte authentifié, avec une authentification de moins de 5 min ({@code @RequireRecentAuth}).
 * L'URI {@code otpauth://} et les codes de secours ne sont renvoyés qu'une fois, jamais journalisés ni mis en cache.
 */
@Path("/mfa")
@RolesAllowed({Roles.CLINICIEN, Roles.SPECIALISTE, Roles.CHERCHEUR, Roles.RESPONSABLE_SECURITE, Roles.ADMINISTRATEUR})
@RequireRecentAuth
public class MfaResource {

    @Inject
    IamComponents components;

    /** Ressource CDI. */
    public MfaResource() {
    }

    /** Ressource sur un assemblage donné (tests sans serveur). */
    public MfaResource(IamComponents components) {
        this.components = components;
    }

    @POST
    @Path("/enroll")
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed({Roles.CLINICIEN, Roles.SPECIALISTE, Roles.CHERCHEUR, Roles.RESPONSABLE_SECURITE,
        Roles.ADMINISTRATEUR})
    @RequireRecentAuth
    public Response enroll(@Context SecurityContext security) {
        Optional<IamComponents.Services> s = components.services();
        Optional<MedImagePrincipal> account = account(security);
        if (s.isEmpty()) {
            return HttpSupport.unavailable();
        }
        if (account.isEmpty()) {
            return HttpSupport.error(OAuthError.ACCESS_DENIED);
        }
        try {
            return s.get().mfa().enroll(account.get().tid(), UUID.fromString(account.get().sub()), account.get().authTime())
                    .map(uri -> HttpSupport.json(200, "{\"otpauth_uri\":\"" + uri + "\"}").build())
                    .orElseGet(() -> HttpSupport.error(OAuthError.ACCESS_DENIED));
        } catch (RuntimeException e) {
            return HttpSupport.unavailable();
        }
    }

    @POST
    @Path("/confirm")
    @Consumes(MediaType.APPLICATION_FORM_URLENCODED)
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed({Roles.CLINICIEN, Roles.SPECIALISTE, Roles.CHERCHEUR, Roles.RESPONSABLE_SECURITE,
        Roles.ADMINISTRATEUR})
    @RequireRecentAuth
    public Response confirm(MultivaluedMap<String, String> form, @Context SecurityContext security) {
        Optional<IamComponents.Services> s = components.services();
        Optional<MedImagePrincipal> account = account(security);
        if (s.isEmpty()) {
            return HttpSupport.unavailable();
        }
        if (account.isEmpty()) {
            return HttpSupport.error(OAuthError.ACCESS_DENIED);
        }
        try {
            Optional<List<String>> codes = s.get().mfa().confirm(account.get().tid(),
                    UUID.fromString(account.get().sub()), account.get().authTime(), HttpSupport.param(form, "totp"));
            if (codes.isEmpty()) {
                return HttpSupport.error(OAuthError.ACCESS_DENIED);
            }
            return HttpSupport.json(200, "{\"recovery_codes\":[\"" + String.join("\",\"", codes.get()) + "\"]}")
                    .build();
        } catch (IllegalArgumentException e) {
            return HttpSupport.error(OAuthError.INVALID_REQUEST);
        } catch (RuntimeException e) {
            return HttpSupport.unavailable();
        }
    }

    /**
     * Principal du jeton vérifié dont le {@code sub} est un identifiant de compte ; son tenant ({@code tid}) est celui
     * de l'opération, jamais une valeur de la requête.
     */
    private static Optional<MedImagePrincipal> account(SecurityContext security) {
        if (security == null || !(security.getUserPrincipal() instanceof MedImagePrincipal p)) {
            return Optional.empty();
        }
        try {
            UUID.fromString(p.sub());
            return Optional.of(p);
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }
}
