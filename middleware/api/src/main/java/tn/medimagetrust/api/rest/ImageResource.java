package tn.medimagetrust.api.rest;

import jakarta.annotation.security.RolesAllowed;
import jakarta.enterprise.inject.Instance;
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
import jakarta.ws.rs.HeaderParam;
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
import tn.medimagetrust.api.data.ApiPersistence;
import tn.medimagetrust.api.data.ImageRow;
import tn.medimagetrust.api.data.Page;
import tn.medimagetrust.api.images.ImageConflictException;
import tn.medimagetrust.api.images.ImageService;
import tn.medimagetrust.api.images.RoniDecision;
import tn.medimagetrust.api.images.SecondPersonException;
import tn.medimagetrust.api.jobs.ProcessingQueue;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.error.Problems;
import tn.medimagetrust.common.limit.UsageGate;
import tn.medimagetrust.common.limit.UsageLimits;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.token.StrictJson;
import tn.medimagetrust.common.web.NoStore;
import tn.medimagetrust.dicom.DicomRejectedException;
import tn.medimagetrust.embedding.EmbeddingProfile;

import java.io.IOException;
import java.io.InputStream;
import java.time.Clock;
import java.time.Duration;
import java.util.HexFormat;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * {@code /api/images} : import, liste, aperçu, masque RONI et décision ({@code frontend/openapi/medimage.yaml}).
 *
 * <p>Image inexistante ou d'un autre établissement : même 404. Aucune réponse ne cite une valeur du fichier.</p>
 */
@Path("/images")
@NoStore
@RolesAllowed({Roles.CLINICIEN, Roles.SPECIALISTE})
public class ImageResource {

    private static final int MAX_DECISION_BYTES = 1024;
    private static final int UNPROCESSABLE = 422;

    @Inject
    ImageService images;
    @Inject
    ProcessingQueue queue;
    @Inject
    Instance<AuditSink> auditSinks;

    @Inject
    ApiPersistence persistence;

    /** Réserve un import dans les quotas de la journée ; rend l'attente s'il est refusé. */
    interface Quota {
        Optional<Duration> take(MedImagePrincipal who, long bytes);
    }

    /** Quota de la journée atteint ; le corps n'a pas été lu. */
    private static final class QuotaReachedException extends RuntimeException {
        private static final long serialVersionUID = 1L;
        private final transient Duration wait;

        QuotaReachedException(Duration wait) {
            super("Quota d'import atteint", null, false, false);
            this.wait = wait;
        }
    }

    private final Clock clock;
    private final Quota quota;
    private AuditSink givenAudit;

    /** Ressource gérée par le serveur. */
    public ImageResource() {
        this.clock = Clock.systemUTC();
        this.quota = (who, bytes) -> new UsageLimits(persistence.sessions(), clock)
                .takeImport(who.tid(), UUID.fromString(who.sub()), bytes);
    }

    /** Dépendances données (tests) : {@code audit} reçoit les événements de la lecture DICOM. */
    ImageResource(ImageService images, ProcessingQueue queue, AuditSink audit, Clock clock) {
        this(images, queue, audit, clock, (who, bytes) -> Optional.empty());
    }

    /** Même chose, avec un quota. */
    ImageResource(ImageService images, ProcessingQueue queue, AuditSink audit, Clock clock, Quota quota) {
        this.quota = quota;
        this.images = images;
        this.queue = queue;
        this.givenAudit = audit;
        this.clock = clock;
    }

    @GET
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed({Roles.CLINICIEN, Roles.SPECIALISTE})
    public String listerImages(@Context SecurityContext sc, @QueryParam("curseur") String cursor,
                               @QueryParam("taille") String size) {
        Page<ImageRow> page = images.list(Requests.principal(sc), Requests.position(cursor), Requests.size(size));
        JsonArrayBuilder rows = Json.createArrayBuilder();
        page.rows().forEach(row -> rows.add(json(row)));
        JsonObjectBuilder out = Json.createObjectBuilder().add("images", rows);
        page.next().ifPresent(next -> out.add("suivant", next.cursor()));
        return out.build().toString();
    }

    /**
     * Import (CU02) : taille annoncée obligatoire, corps lu dans une place réservée, empreinte recalculée et comparée à
     * {@code Repr-Digest}, puis lecture DICOM, analyse et chiffrement. Quota de la journée réservé avant la lecture du corps :
     * un fichier ensuite refusé compte aussi.
     */
    @POST
    @Consumes("application/dicom")
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed({Roles.CLINICIEN, Roles.SPECIALISTE})
    public Response importerImage(@Context SecurityContext sc, @HeaderParam("Repr-Digest") String reprDigest,
                                  @HeaderParam(HttpHeaders.CONTENT_LENGTH) String length, InputStream body) {
        MedImagePrincipal who = Requests.principal(sc);
        Upload upload = Upload.of(reprDigest, length, body, clock);
        ImageRow row;
        try {
            row = upload.receive(queue, () -> images.requireConfigured(who), file -> {
                // Une fois la place obtenue : un envoi refusé faute de place ne consomme pas le quota. Un import arrêté ensuite
                // pendant l'essai de marquage l'a consommé, comme un fichier refusé.
                quota.take(who, upload.size()).ifPresent(wait -> {
                    throw new QuotaReachedException(wait);
                });
                return record(who, file);
            });
        } catch (QuotaReachedException e) {
            return UsageGate.tooMany(Problems.IMPORT_QUOTA_EXCEEDED, e.wait);
        }
        return Response.status(Response.Status.CREATED).header(HttpHeaders.LOCATION, "/api/images/" + row.id)
                .entity(detail(row, who).toString()).build();
    }

    /** Dans une place d'envoi : lecture du corps, contrôle de l'empreinte, import. */
    private ImageRow record(MedImagePrincipal who, Upload.Body body) {
        Upload.File file = body.read(() -> images.refused(who, "digest_mismatch"));
        try {
            return images.importImage(who, file.bytes(), file.sha256(),
                    new DicomAuditAdapter(audit(), who.tid(), who.sub(), clock));
        } catch (DicomRejectedException e) {
            throw new ClientErrorException(UNPROCESSABLE);
        }
    }

    @GET
    @Path("/{imageId}")
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed({Roles.CLINICIEN, Roles.SPECIALISTE})
    public String lireImage(@Context SecurityContext sc, @PathParam("imageId") String imageId) {
        MedImagePrincipal who = Requests.principal(sc);
        return detail(images.find(who, Requests.id(imageId)).orElseThrow(NotFoundException::new), who).toString();
    }

    @GET
    @Path("/{imageId}/apercu")
    @Produces("image/png")
    @RolesAllowed({Roles.CLINICIEN, Roles.SPECIALISTE})
    public byte[] apercuImage(@Context SecurityContext sc, @PathParam("imageId") String imageId) {
        try {
            return images.preview(Requests.principal(sc), Requests.id(imageId)).orElseThrow(NotFoundException::new);
        } catch (ImageConflictException e) {
            throw new ClientErrorException(Response.Status.CONFLICT);
        }
    }

    @GET
    @Path("/{imageId}/roni-masque")
    @Produces("image/png")
    @RolesAllowed({Roles.CLINICIEN, Roles.SPECIALISTE})
    public byte[] masqueRoni(@Context SecurityContext sc, @PathParam("imageId") String imageId) {
        return images.mask(Requests.principal(sc), Requests.id(imageId)).orElseThrow(NotFoundException::new);
    }

    @POST
    @Path("/{imageId}/decision-roni")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed({Roles.CLINICIEN, Roles.SPECIALISTE})
    public Response deciderRoni(@Context SecurityContext sc, @PathParam("imageId") String imageId, InputStream body) {
        MedImagePrincipal who = Requests.principal(sc);
        UUID id = Requests.id(imageId);
        RoniDecision decision = decision(body);
        try {
            return Response.ok(detail(images.decide(who, id, decision).orElseThrow(NotFoundException::new), who)
                    .toString()).build();
        } catch (SecondPersonException e) {
            return Problems.builder(409, Problems.SECOND_PERSON_REQUIRED).build();
        } catch (ImageConflictException e) {
            throw new ClientErrorException(Response.Status.CONFLICT);
        }
    }

    // ---------------------------------------------------------------------------------------------- entrées

    /** {@code {"decision":"valider","aucunTexteIncruste":true}} ou {@code {"decision":"refuser","motif":"…"}}, rien d'autre. */
    static RoniDecision decision(InputStream body) {
        try {
            JsonObject json = StrictJson.object(body == null ? null : body.readNBytes(MAX_DECISION_BYTES + 1),
                    MAX_DECISION_BYTES);
            String decision = json.get("decision") instanceof JsonString s ? s.getString() : "";
            if ("valider".equals(decision) && json.keySet().equals(Set.of("decision", "aucunTexteIncruste"))
                    && json.get("aucunTexteIncruste") == JsonValue.TRUE) {
                return RoniDecision.validated();
            }
            if ("refuser".equals(decision) && json.keySet().equals(Set.of("decision", "motif"))
                    && json.get("motif") instanceof JsonString motif) {
                for (RoniDecision.Refusal r : RoniDecision.Refusal.values()) {
                    if (r.code().equals(motif.getString())) {
                        return RoniDecision.refused(r);
                    }
                }
            }
        } catch (IllegalArgumentException | IOException e) {
            throw new BadRequestException();
        }
        throw new BadRequestException();
    }

    // ---------------------------------------------------------------------------------------------- réponses

    private static JsonObjectBuilder json(ImageRow row) {
        JsonObjectBuilder out = Json.createObjectBuilder().add("id", row.id.toString()).add("etat", row.state);
        if (row.notMarkableReason != null) {
            out.add("motifNonMarquable", row.notMarkableReason);
        }
        out.add("modalite", row.modality).add("lignes", row.pixelRows).add("colonnes", row.pixelCols)
                .add("importeeLe", row.importedAt.toString()).add("sha256", HexFormat.of().formatHex(row.sha256));
        if (row.roniMaskSha256 != null) {
            out.add("roni", Json.createObjectBuilder().add("blocs", row.roniBlocks)
                    .add("blocsRequis", EmbeddingProfile.MIN_RONI_BLOCKS)
                    .add("versionProfil", row.roniProfileVersion.toString()));
        }
        return out;
    }

    /** Une image seule ; la référence de dossier est donnée au clinicien seulement (seul rôle de l'extraction du lien). */
    private JsonObject detail(ImageRow row, MedImagePrincipal who) {
        JsonObjectBuilder out = json(row);
        if (who.roles().contains(Roles.CLINICIEN)) {
            out.add("referenceDossier", row.caseRef.toString());
        }
        if (images.otherPersonRequired(who, row)) {
            out.add("validationAutrePersonne", true);
        }
        return out.build();
    }

    private Optional<AuditSink> audit() {
        if (givenAudit != null) {
            return Optional.of(givenAudit);
        }
        try {
            return auditSinks.isResolvable() ? Optional.of(auditSinks.get()) : Optional.empty();
        } catch (RuntimeException e) {
            return Optional.empty();
        }
    }
}
