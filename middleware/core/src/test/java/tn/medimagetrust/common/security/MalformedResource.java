package tn.medimagetrust.common.security;

import jakarta.annotation.security.RolesAllowed;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;

import static tn.medimagetrust.common.security.RequireAttribute.Source.PATH_PARAM;

/** Ressource de test : chaque méthode porte une annotation mal formée, qui doit faire échouer le démarrage. */
@Path("/mal/{etab}")
@RolesAllowed(Roles.CLINICIEN)
public class MalformedResource {

    /** etab sans paramètre de chemin. */
    @GET
    @RequireAttribute(name = "etab", equals = "H1")
    public String etabConstant() {
        return "";
    }

    /** Paramètre absent du gabarit @Path. */
    @GET
    @RequireAttribute(name = "etab", source = PATH_PARAM, param = "hopital")
    public String etabUnknownParam() {
        return "";
    }

    /** amr sans valeur. */
    @GET
    @RequireAttribute(name = "amr")
    public String amrEmpty() {
        return "";
    }

    /** Attribut inconnu. */
    @GET
    @RequireAttribute(name = "role", equals = "admin")
    public String unknownAttribute() {
        return "";
    }

    /** amr lu dans un paramètre de chemin. */
    @GET
    @RequireAttribute(name = "amr", source = PATH_PARAM, param = "etab")
    public String amrFromPath() {
        return "";
    }

    /** Âge nul. */
    @GET
    @RequireRecentAuth(maxAgeSeconds = 0)
    public String zeroAge() {
        return "";
    }
}
