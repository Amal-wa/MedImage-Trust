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
import jakarta.ws.rs.ServiceUnavailableException;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.HttpHeaders;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.SecurityContext;
import tn.medimagetrust.api.data.ImageRow;
import tn.medimagetrust.api.data.Page;
import tn.medimagetrust.api.images.ImageConflictException;
import tn.medimagetrust.api.images.ImageService;
import tn.medimagetrust.api.images.RoniDecision;
import tn.medimagetrust.api.images.SecondPersonException;
import tn.medimagetrust.api.jobs.ProcessingQueue;
import tn.medimagetrust.api.keys.ServiceNotConfiguredException;
import tn.medimagetrust.api.storage.StoredDicom;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.error.Problems;
import tn.medimagetrust.common.log.SafeLog;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.token.StrictJson;
import tn.medimagetrust.common.web.NoStore;
import tn.medimagetrust.dicom.DicomReader;
import tn.medimagetrust.dicom.DicomRejectedException;
import tn.medimagetrust.embedding.EmbeddingProfile;

import java.io.IOException;
import java.io.InputStream;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * {@code /api/images} : import, liste, aperçu, masque RONI et décision ({@code frontend/openapi/medimage.yaml}).
 *
 * <p>Image inexistante ou d'un autre établissement : même 404. Aucune réponse ne cite une valeur du fichier.</p>
 */
@Path("/images")
@NoStore
@RolesAllowed({Roles.CLINICIEN, Roles.SPECIALISTE})
public class ImageResource {

    private static final Pattern REPR_DIGEST = Pattern.compile("sha-256=:([A-Za-z0-9+/]{43}=):");
    private static final Pattern LENGTH = Pattern.compile("[0-9]{1,18}");
    private static final int MAX_DECISION_BYTES = 1024;
    private static final int UNPROCESSABLE = 422;
    /** Durée totale de réception d'un fichier : le délai d'envoi de la PWA. */
    private static final Duration UPLOAD_TIME = Duration.ofSeconds(120);

    @Inject
    ImageService images;
    @Inject
    ProcessingQueue queue;
    @Inject
    Instance<AuditSink> auditSinks;

    private final Clock clock;
    private AuditSink givenAudit;

    /** Ressource gérée par le serveur. */
    public ImageResource() {
        this.clock = Clock.systemUTC();
    }

    /** Dépendances données (tests) : {@code audit} reçoit les événements de la lecture DICOM. */
    ImageResource(ImageService images, ProcessingQueue queue, AuditSink audit, Clock clock) {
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
     * {@code Repr-Digest}, puis lecture DICOM, analyse et chiffrement.
     */
    @POST
    @Consumes("application/dicom")
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed({Roles.CLINICIEN, Roles.SPECIALISTE})
    public Response importerImage(@Context SecurityContext sc, @HeaderParam("Repr-Digest") String reprDigest,
                                  @HeaderParam(HttpHeaders.CONTENT_LENGTH) String length, InputStream body) {
        MedImagePrincipal who = Requests.principal(sc);
        Matcher announced = REPR_DIGEST.matcher(reprDigest == null ? "" : reprDigest);
        if (!announced.matches() || length == null || !LENGTH.matcher(length).matches() || body == null) {
            throw new BadRequestException();
        }
        long size = Long.parseLong(length);
        if (size > DicomReader.MAX_FILE_BYTES) {
            throw new ClientErrorException(Response.Status.REQUEST_ENTITY_TOO_LARGE);
        }
        if (size == 0) {
            throw new BadRequestException();
        }
        byte[] expected = Base64.getDecoder().decode(announced.group(1));
        ImageRow row;
        try {
            images.requireConfigured(who);
            row = queue.upload(() -> record(who, body, (int) size, expected));
        } catch (ServiceUnavailableException | ServiceNotConfiguredException e) {
            // Corps lu et jeté : sinon le serveur coupe la connexion et le client perd souvent la réponse 503.
            discard(body);
            throw e;
        }
        return Response.status(Response.Status.CREATED).header(HttpHeaders.LOCATION, "/api/images/" + row.id)
                .entity(detail(row, who).toString()).build();
    }

    /** Dans une place d'envoi : lecture du corps, contrôle de l'empreinte, import. */
    private ImageRow record(MedImagePrincipal who, InputStream body, int size, byte[] expected) {
        byte[] file = read(body, size);
        byte[] sha256 = StoredDicom.sha256(file);
        if (!MessageDigest.isEqual(expected, sha256)) {
            images.refused(who, "digest_mismatch");
            throw new ClientErrorException(UNPROCESSABLE);
        }
        try {
            return images.importImage(who, file, sha256,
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

    /**
     * Exactement {@code size} octets : corps plus court ou plus long que la taille annoncée, refus. Durée totale
     * bornée : un envoi très lent ne garde pas une des places réservées.
     */
    private byte[] read(InputStream in, int size) {
        try {
            Instant deadline = clock.instant().plus(UPLOAD_TIME);
            byte[] file = new byte[size];
            int done = 0;
            while (done < size) {
                int n = in.read(file, done, Math.min(size - done, 64 * 1024));
                if (n < 0) {
                    throw new BadRequestException();
                }
                done += n;
                if (clock.instant().isAfter(deadline)) {
                    throw new ClientErrorException(Response.Status.REQUEST_TIMEOUT);
                }
            }
            if (in.read() == -1) {
                return file;
            }
        } catch (IOException e) {
            throw new BadRequestException();
        }
        throw new BadRequestException();
    }

    /** Lit et jette le reste du corps, sans le garder en mémoire, dans la même durée totale que {@link #read}. */
    private void discard(InputStream in) {
        Instant deadline = clock.instant().plus(UPLOAD_TIME);
        byte[] buffer = new byte[64 * 1024];
        try {
            while (in.read(buffer) >= 0 && clock.instant().isBefore(deadline)) {
                // rien à garder
            }
        } catch (IOException e) {
            SafeLog.warn("Corps d'un envoi refusé non lu en entier ({0})", e.getClass().getSimpleName());
        }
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
