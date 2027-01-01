package tn.medimagetrust.common.security;

import jakarta.annotation.security.RolesAllowed;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;

import static tn.medimagetrust.common.security.RequireAttribute.Source.PATH_PARAM;

/** Ressource de test : règles ABAC et de ré-authentification bien formées. */
@Path("/etablissements/{etab}/images")
@RolesAllowed(Roles.CLINICIEN)
public class SampleResource {

    @GET
    @RequireAttribute(name = "etab", source = PATH_PARAM, param = "etab")
    public String list() {
        return "ok";
    }

    @GET
    @Path("/lien")
    @RequireAttribute(name = "etab", source = PATH_PARAM, param = "etab")
    @RequireAttribute(name = "amr", equals = "otp")
    public String extract() {
        return "ok";
    }

    @GET
    @Path("/otp")
    @RequireAttribute(name = "amr", equals = "otp")
    public String otpOnly() {
        return "ok";
    }

    @GET
    @Path("/sensible")
    @RequireRecentAuth(maxAgeSeconds = 300)
    public String sensitive() {
        return "ok";
    }

    @GET
    @Path("/libre")
    public String free() {
        return "ok";
    }
}
