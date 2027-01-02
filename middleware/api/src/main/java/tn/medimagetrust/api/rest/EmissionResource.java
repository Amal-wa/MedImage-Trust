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
import jakarta.ws.rs.ClientErrorException;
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
import tn.medimagetrust.api.data.ProtocolRow;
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
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;

/** Émission clinique (CU03) et export de recherche (CU04) : destinataires, protocoles, demandes, suivi ({@code frontend/openapi/medimage.yaml}). */
@Path("/")
@NoStore
@RolesAllowed(Roles.CLINICIEN)
public class EmissionResource {

    private static final int MAX_REQUEST_BYTES = 1024;
    /** Copie non marquée : la personne a regardé l'aperçu et n'y voit aucun texte. */
    private static final String ATTESTATION = "attestationAucunTexteVisible";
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

    @GET
    @Path("/protocoles")
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed(Roles.CLINICIEN)
    public String listerProtocoles(@Context SecurityContext sc) {
        JsonArrayBuilder out = Json.createArrayBuilder();
        for (ProtocolRow p : emissions.protocols(Requests.principal(sc))) {
            out.add(Json.createObjectBuilder().add("id", p.id.toString()).add("libelle", p.label)
                    .add("laboratoireId", p.laboratoryId.toString()).add("jetonAutorise", p.tokenAllowed));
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
        return submit(sc, demand(body));
    }

    @POST
    @Path("/exports-recherche")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed(Roles.CLINICIEN)
    @RequireRecentAuth
    public Response exporterRecherche(@Context SecurityContext sc, InputStream body) {
        return submit(sc, export(body));
    }

    private Response submit(SecurityContext sc, EmissionService.Demand demand) {
        try {
            EmissionService.Status status = emissions.submit(Requests.principal(sc), demand)
                    .orElseThrow(NotFoundException::new);
            return Response.accepted(json(status).toString())
                    .header(HttpHeaders.LOCATION, "/api/emissions/" + status.id()).build();
        } catch (EmissionRefusedException e) {
            return Problems.builder(409, switch (e.reason()) {
                case STATE, PROTOCOL -> Problem.ABOUT_BLANK;
                case DEGRADED_FORBIDDEN -> Problems.DEGRADED_MODE_FORBIDDEN;
                case CAUSE_FORBIDDEN -> Problems.UNMARKED_COPY_FORBIDDEN;
                case ATTESTATION_REQUIRED -> Problems.ATTESTATION_REQUIRED;
                case BURNED_IN_FORBIDDEN -> Problems.BURNED_IN_FORBIDDEN;
                case REASON_REQUIRED -> Problems.UNMARKED_REASON_REQUIRED;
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

    /**
     * {@code {"imageId":"…","destinataireId":"…","modeDegradeAccepte":false}}, et au besoin {@code "motifNonMarquee":"…"} ou
     * {@code "attestationAucunTexteVisible":true} ; rien d'autre.
     */
    private static EmissionService.Demand demand(InputStream body) {
        JsonObject json = object(body, Set.of("imageId", "destinataireId", "modeDegradeAccepte"),
                Set.of("motifNonMarquee", ATTESTATION));
        JsonValue accepted = json.get("modeDegradeAccepte");
        boolean attested = json.containsKey(ATTESTATION);
        if (accepted != JsonValue.TRUE && accepted != JsonValue.FALSE || attested && json.get(ATTESTATION) != JsonValue.TRUE) {
            throw new BadRequestException();
        }
        try {
            return EmissionService.Demand.clinical(id(json, "imageId"), id(json, "destinataireId"),
                    accepted == JsonValue.TRUE, json.containsKey("motifNonMarquee") ? text(json, "motifNonMarquee") : null,
                    attested);
        } catch (IllegalArgumentException e) {
            throw new BadRequestException();
        }
    }

    /**
     * {@code {"imageId":"…","laboratoireId":"…","protocoleId":"…","attestationAucunIdentifiantIncruste":true}}, rien
     * d'autre. Sans l'attestation : 422 (RM08, SEC-M05).
     */
    private static EmissionService.Demand export(InputStream body) {
        String attestation = "attestationAucunIdentifiantIncruste";
        JsonObject json = object(body, Set.of("imageId", "laboratoireId", "protocoleId"), Set.of(attestation));
        try {
            EmissionService.Demand demand = EmissionService.Demand.research(id(json, "imageId"),
                    id(json, "laboratoireId"), id(json, "protocoleId"));
            if (json.get(attestation) != JsonValue.TRUE) {
                throw new ClientErrorException(422);
            }
            return demand;
        } catch (IllegalArgumentException e) {
            throw new BadRequestException();
        }
    }

    /** Objet JSON strict avec exactement les champs {@code required}, et ceux de {@code optional} présents. */
    private static JsonObject object(InputStream body, Set<String> required, Set<String> optional) {
        try {
            JsonObject json = StrictJson.object(body == null ? null : body.readNBytes(MAX_REQUEST_BYTES + 1),
                    MAX_REQUEST_BYTES);
            Set<String> names = new HashSet<>(json.keySet());
            names.removeAll(optional);
            if (names.equals(required)) {
                return json;
            }
        } catch (IllegalArgumentException | IOException e) {
            throw new BadRequestException();
        }
        throw new BadRequestException();
    }

    /** @throws IllegalArgumentException autre chose qu'une chaîne */
    private static String text(JsonObject json, String name) {
        if (json.get(name) instanceof JsonString value) {
            return value.getString();
        }
        throw new IllegalArgumentException("chaîne attendue");
    }

    private static UUID id(JsonObject json, String name) {
        return Requests.uuid(text(json, name));
    }

    private static JsonObject json(EmissionService.Status s) {
        JsonObjectBuilder out = Json.createObjectBuilder().add("id", s.id().toString())
                .add("imageId", s.imageId().toString()).add("destinataireId", s.recipientId().toString())
                .add("flux", s.flow()).add("etat", s.state());
        if (s.reason() != null) {
            out.add("motif", s.reason());
        }
        return out.add("creeeLe", s.createdAt().toString()).build();
    }
}
