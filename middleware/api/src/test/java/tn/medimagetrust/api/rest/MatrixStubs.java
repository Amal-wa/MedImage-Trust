package tn.medimagetrust.api.rest;

import jakarta.annotation.security.RolesAllowed;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.Path;
import tn.medimagetrust.common.security.RequireRecentAuth;

import static tn.medimagetrust.common.security.Roles.ADMINISTRATEUR;
import static tn.medimagetrust.common.security.Roles.RESPONSABLE_SECURITE;

/**
 * Opérations métier <b>factices</b> (réponse 204), pour jouer toute la matrice des droits avant que les ressources
 * existent. Une ressource livrée remplace ses méthodes ici : le test échoue si une opération manque ou est en double.
 */
@Path("/")
public class MatrixStubs {

    @GET
    @Path("/alertes")
    @RolesAllowed(RESPONSABLE_SECURITE)
    public void listerAlertes() {
    }

    @GET
    @Path("/journal")
    @RolesAllowed(RESPONSABLE_SECURITE)
    public void lireJournal() {
    }

    @POST
    @Path("/journal/verification")
    @RolesAllowed(RESPONSABLE_SECURITE)
    public void verifierChaine() {
    }

    @GET
    @Path("/admin/parametres")
    @RolesAllowed(ADMINISTRATEUR)
    public void listerParametres() {
    }

    @PUT
    @Path("/admin/parametres/{cle}")
    @RolesAllowed(ADMINISTRATEUR)
    @RequireRecentAuth
    public void modifierParametre() {
    }

    @GET
    @Path("/cles")
    @RolesAllowed(RESPONSABLE_SECURITE)
    public void listerCles() {
    }

    @POST
    @Path("/cles")
    @RolesAllowed(RESPONSABLE_SECURITE)
    @RequireRecentAuth
    public void enregistrerCle() {
    }

    @POST
    @Path("/cles/{kid}/renouvellement")
    @RolesAllowed(RESPONSABLE_SECURITE)
    @RequireRecentAuth
    public void renouvelerCle() {
    }

    @POST
    @Path("/cles/{kid}/revocation")
    @RolesAllowed(RESPONSABLE_SECURITE)
    @RequireRecentAuth
    public void revoquerCle() {
    }
}
