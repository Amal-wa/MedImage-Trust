package tn.medimagetrust.api.rest;

import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.json.Json;
import jakarta.json.JsonArrayBuilder;
import jakarta.json.JsonObjectBuilder;
import jakarta.ws.rs.ClientErrorException;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.SecurityContext;
import tn.medimagetrust.api.data.Page;
import tn.medimagetrust.api.data.ReceptionRow;
import tn.medimagetrust.api.emission.ReceptionService;
import tn.medimagetrust.api.images.ImageConflictException;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.web.NoStore;
import tn.medimagetrust.common.security.Roles;

import java.util.UUID;

/**
 * {@code /api/reception} : copies reçues (CU15). Aucune route ne rend un original (SEC-F05), et une copie adressée à un
 * autre compte donne le même 404 qu'une copie inexistante.
 */
@Path("/reception")
@NoStore
@RolesAllowed({Roles.SPECIALISTE, Roles.CHERCHEUR})
public class ReceptionResource {

    @Inject
    ReceptionService receptions;
    @Inject
    DownloadSlot slot;

    /** Ressource gérée par le serveur. */
    public ReceptionResource() {
    }

    /** Dépendances données (tests). */
    ReceptionResource(ReceptionService receptions, DownloadSlot slot) {
        this.receptions = receptions;
        this.slot = slot;
    }

    @GET
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed({Roles.SPECIALISTE, Roles.CHERCHEUR})
    public String listerReception(@Context SecurityContext sc, @QueryParam("curseur") String cursor,
                                  @QueryParam("taille") String size) {
        Page<ReceptionRow> page = receptions.list(Requests.principal(sc), Requests.position(cursor), Requests.size(size));
        JsonArrayBuilder rows = Json.createArrayBuilder();
        page.rows().forEach(row -> rows.add(json(row)));
        JsonObjectBuilder out = Json.createObjectBuilder().add("copies", rows);
        page.next().ifPresent(next -> out.add("suivant", next.cursor()));
        return out.build().toString();
    }

    @GET
    @Path("/{emissionId}")
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed({Roles.SPECIALISTE, Roles.CHERCHEUR})
    public String lireCopieRecue(@Context SecurityContext sc, @PathParam("emissionId") String emissionId) {
        return json(receptions.find(Requests.principal(sc), Requests.id(emissionId)).orElseThrow(NotFoundException::new))
                .build().toString();
    }

    @GET
    @Path("/{emissionId}/apercu")
    @Produces("image/png")
    @RolesAllowed({Roles.SPECIALISTE, Roles.CHERCHEUR})
    public byte[] apercuCopie(@Context SecurityContext sc, @PathParam("emissionId") String emissionId) {
        try {
            return receptions.preview(Requests.principal(sc), Requests.id(emissionId)).orElseThrow(NotFoundException::new);
        } catch (ImageConflictException e) {
            throw new ClientErrorException(Response.Status.CONFLICT);
        }
    }

    @GET
    @Path("/{emissionId}/copie")
    @Produces("application/dicom")
    @RolesAllowed({Roles.SPECIALISTE, Roles.CHERCHEUR})
    public Response telechargerCopie(@Context SecurityContext sc, @PathParam("emissionId") String emissionId) {
        MedImagePrincipal who = Requests.principal(sc);
        UUID id = Requests.id(emissionId);
        slot.take();
        byte[] copy = receptions.download(who, id).orElseThrow(NotFoundException::new);
        return Response.ok(copy, "application/dicom")
                .header(HttpHeaders.CONTENT_DISPOSITION, "attachment; filename=\"copie-" + id + ".dcm\"").build();
    }

    private static JsonObjectBuilder json(ReceptionRow row) {
        return Json.createObjectBuilder().add("id", row.emissionId.toString()).add("flux", row.flow)
                .add("emetteur", row.senderLabel).add("recueLe", row.receivedAt.toString())
                .add("modalite", row.modality).add("degradee", row.degraded);
    }
}
