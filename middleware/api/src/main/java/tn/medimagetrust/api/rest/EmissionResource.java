package tn.medimagetrust.api.rest;

import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.json.Json;
import jakarta.json.JsonArrayBuilder;
import jakarta.json.JsonObject;
import jakarta.json.JsonObjectBuilder;
import jakarta.json.JsonString;
import jakarta.json.JsonValue;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.SecurityContext;
import tn.medimagetrust.api.data.RecipientRow;
import tn.medimagetrust.api.emission.EmissionRefusedException;
import tn.medimagetrust.api.emission.EmissionService;
import tn.medimagetrust.common.error.Problem;
import tn.medimagetrust.common.error.Problems;
import tn.medimagetrust.common.token.StrictJson;
import tn.medimagetrust.common.web.NoStore;
import tn.medimagetrust.common.security.RequireRecentAuth;
import tn.medimagetrust.common.security.Roles;

import java.io.IOException;
import java.io.InputStream;
import java.util.Set;
import java.util.UUID;

/** Émission clinique (CU03) : destinataires, demande, suivi ({@code frontend/openapi/medimage.yaml}). */
@Path("/")
@NoStore
@RolesAllowed(Roles.CLINICIEN)
public class EmissionResource {

    private static final int MAX_REQUEST_BYTES = 1024;
    private static final Set<String> FLOWS = Set.of("clinique", "recherche");

    @Inject
    EmissionService emissions;

    /** Ressource gérée par le serveur. */
    public EmissionResource() {
    }

    /** Service donné (tests). */
    EmissionResource(EmissionService emissions) {
        this.emissions = emissions;
    }

    @GET
    @Path("/destinataires")
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed(Roles.CLINICIEN)
    public String listerDestinataires(@Context SecurityContext sc, @QueryParam("flux") String flow) {
        if (flow == null || !FLOWS.contains(flow)) {
            throw new BadRequestException();
        }
        JsonArrayBuilder out = Json.createArrayBuilder();
        for (RecipientRow r : emissions.recipients(Requests.principal(sc), flow)) {
            out.add(Json.createObjectBuilder().add("id", r.id.toString()).add("libelle", r.label)
                    .add("etablissement", r.institution).add("flux", r.flow));
        }
        return out.build().toString();
    }

    @POST
    @Path("/emissions")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed(Roles.CLINICIEN)
    @RequireRecentAuth
    public Response emettreClinique(@Context SecurityContext sc, InputStream body) {
        Demand demand = demand(body);
        try {
            EmissionService.Status status = emissions.submit(Requests.principal(sc), demand.image(), demand.recipient(),
                    demand.degradedAccepted()).orElseThrow(NotFoundException::new);
            return Response.accepted(json(status).toString())
                    .header(HttpHeaders.LOCATION, "/api/emissions/" + status.id()).build();
        } catch (EmissionRefusedException e) {
            return Problems.builder(409, switch (e.reason()) {
                case STATE -> Problem.ABOUT_BLANK;
                case DEGRADED_FORBIDDEN -> Problems.DEGRADED_MODE_FORBIDDEN;
                case RECIPIENT_LIMIT -> Problems.RECIPIENT_LIMIT;
            }).build();
        }
    }

    @GET
    @Path("/emissions/{emissionId}")
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed(Roles.CLINICIEN)
    public String lireEmission(@Context SecurityContext sc, @PathParam("emissionId") String emissionId) {
        return json(emissions.find(Requests.principal(sc), Requests.id(emissionId)).orElseThrow(NotFoundException::new))
                .toString();
    }

    private record Demand(UUID image, UUID recipient, boolean degradedAccepted) {
    }

    /** {@code {"imageId":"…","destinataireId":"…","modeDegradeAccepte":false}}, rien d'autre. */
    private static Demand demand(InputStream body) {
        try {
            JsonObject json = StrictJson.object(body == null ? null : body.readNBytes(MAX_REQUEST_BYTES + 1),
                    MAX_REQUEST_BYTES);
            JsonValue accepted = json.get("modeDegradeAccepte");
            if (json.keySet().equals(Set.of("imageId", "destinataireId", "modeDegradeAccepte"))
                    && json.get("imageId") instanceof JsonString image
                    && json.get("destinataireId") instanceof JsonString recipient
                    && (accepted == JsonValue.TRUE || accepted == JsonValue.FALSE)) {
                return new Demand(Requests.uuid(image.getString()), Requests.uuid(recipient.getString()),
                        accepted == JsonValue.TRUE);
            }
        } catch (IllegalArgumentException | IOException e) {
            throw new BadRequestException();
        }
        throw new BadRequestException();
    }

    private static JsonObject json(EmissionService.Status s) {
        JsonObjectBuilder out = Json.createObjectBuilder().add("id", s.id().toString())
                .add("imageId", s.imageId().toString()).add("destinataireId", s.recipientId().toString())
                .add("flux", "clinique").add("etat", s.state());
        if (s.reason() != null) {
            out.add("motif", s.reason());
        }
        return out.add("creeeLe", s.createdAt().toString()).build();
    }
}
