package tn.medimagetrust.api.rest;

import jakarta.annotation.security.RolesAllowed;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.Path;
import tn.medimagetrust.common.security.RequireRecentAuth;

import static tn.medimagetrust.common.security.Roles.ADMINISTRATEUR;
import static tn.medimagetrust.common.security.Roles.CHERCHEUR;
import static tn.medimagetrust.common.security.Roles.CLINICIEN;
import static tn.medimagetrust.common.security.Roles.RESPONSABLE_SECURITE;
import static tn.medimagetrust.common.security.Roles.SPECIALISTE;

/**
 * Opérations métier <b>factices</b> (réponse 204), pour jouer toute la matrice des droits avant que les ressources
 * existent. Une ressource livrée remplace ses méthodes ici : le test échoue si une opération manque ou est en double.
 */
@Path("/")
public class MatrixStubs {

    @GET
    @Path("/images")
    @RolesAllowed({CLINICIEN, SPECIALISTE})
    public void listerImages() {
    }

    @POST
    @Path("/images")
    @RolesAllowed({CLINICIEN, SPECIALISTE})
    public void importerImage() {
    }

    @GET
    @Path("/images/{imageId}")
    @RolesAllowed({CLINICIEN, SPECIALISTE})
    public void lireImage() {
    }

    @GET
    @Path("/images/{imageId}/apercu")
    @RolesAllowed({CLINICIEN, SPECIALISTE})
    public void apercuImage() {
    }

    @GET
    @Path("/images/{imageId}/roni-masque")
    @RolesAllowed({CLINICIEN, SPECIALISTE})
    public void masqueRoni() {
    }

    @POST
    @Path("/images/{imageId}/decision-roni")
    @RolesAllowed({CLINICIEN, SPECIALISTE})
    public void deciderRoni() {
    }

    @GET
    @Path("/destinataires")
    @RolesAllowed(CLINICIEN)
    public void listerDestinataires() {
    }

    @GET
    @Path("/protocoles")
    @RolesAllowed(CLINICIEN)
    public void listerProtocoles() {
    }

    @POST
    @Path("/emissions")
    @RolesAllowed(CLINICIEN)
    @RequireRecentAuth
    public void emettreClinique() {
    }

    @GET
    @Path("/emissions/{emissionId}")
    @RolesAllowed(CLINICIEN)
    public void lireEmission() {
    }

    @POST
    @Path("/exports-recherche")
    @RolesAllowed(CLINICIEN)
    @RequireRecentAuth
    public void exporterRecherche() {
    }

    @GET
    @Path("/reception")
    @RolesAllowed({SPECIALISTE, CHERCHEUR})
    public void listerReception() {
    }

    @GET
    @Path("/reception/{emissionId}")
    @RolesAllowed({SPECIALISTE, CHERCHEUR})
    public void lireCopieRecue() {
    }

    @GET
    @Path("/reception/{emissionId}/apercu")
    @RolesAllowed({SPECIALISTE, CHERCHEUR})
    public void apercuCopie() {
    }

    @GET
    @Path("/reception/{emissionId}/copie")
    @RolesAllowed({SPECIALISTE, CHERCHEUR})
    public void telechargerCopie() {
    }

    @POST
    @Path("/verifications")
    @RolesAllowed({SPECIALISTE, RESPONSABLE_SECURITE})
    public void verifier() {
    }

    @GET
    @Path("/verifications/{traitementId}")
    @RolesAllowed({SPECIALISTE, RESPONSABLE_SECURITE})
    public void lireVerification() {
    }

    @POST
    @Path("/extractions-lien")
    @RolesAllowed(CLINICIEN)
    @RequireRecentAuth
    public void extraireLien() {
    }

    @POST
    @Path("/analyses")
    @RolesAllowed(RESPONSABLE_SECURITE)
    @RequireRecentAuth
    public void analyser() {
    }

    @GET
    @Path("/analyses/{traitementId}")
    @RolesAllowed(RESPONSABLE_SECURITE)
    public void lireAnalyse() {
    }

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
