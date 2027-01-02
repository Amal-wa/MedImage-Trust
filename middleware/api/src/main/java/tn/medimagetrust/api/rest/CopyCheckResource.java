package tn.medimagetrust.api.rest;

import java.io.InputStream;
import java.time.Clock;
import java.util.HexFormat;
import java.util.Optional;
import java.util.function.Supplier;
import java.util.UUID;

import jakarta.annotation.security.RolesAllowed;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import jakarta.json.Json;
import jakarta.json.JsonArrayBuilder;
import jakarta.json.JsonObjectBuilder;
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
import tn.medimagetrust.api.checks.CopyCheckService;
import tn.medimagetrust.api.jobs.ProcessingQueue;
import tn.medimagetrust.api.jobs.ProcessingTimeoutException;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.RequireRecentAuth;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.web.NoStore;
import tn.medimagetrust.dicom.DicomRejectedException;

/**
 * {@code /api/verifications}, {@code /api/extractions-lien}, {@code /api/analyses}
 * ({@code frontend/openapi/medimage.yaml}).
 *
 * <p>Le contrôle est fait pendant l'envoi, dans une place d'envoi, puis dans une place de calcul partagée avec les
 * émissions : la réponse 202 porte déjà le résultat, et le suivi permet de le relire. Seul son demandeur peut le relire ; tout autre compte reçoit le 404 d'un traitement inexistant.</p>
 */
@Path("/")
@NoStore
@RolesAllowed(Roles.RESPONSABLE_SECURITE)
public class CopyCheckResource {

    private static final int UNPROCESSABLE = 422;
    private static final String DICOM = "application/dicom";

    @Inject
    CopyCheckService checks;
    @Inject
    ProcessingQueue queue;
    @Inject
    Instance<AuditSink> auditSinks;

    private final Clock clock;
    private AuditSink givenAudit;

    /** Ressource gérée par le serveur. */
    public CopyCheckResource() {
        this.clock = Clock.systemUTC();
    }

    /** Dépendances données (tests). */
    CopyCheckResource(CopyCheckService checks, ProcessingQueue queue, AuditSink audit, Clock clock) {
        this.checks = checks;
        this.queue = queue;
        this.givenAudit = audit;
        this.clock = clock;
    }

    @POST
    @Path("/verifications")
    @Consumes(DICOM)
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed({Roles.SPECIALISTE, Roles.RESPONSABLE_SECURITE})
    public Response verifier(@Context SecurityContext sc, @HeaderParam("Repr-Digest") String reprDigest,
                             @HeaderParam(HttpHeaders.CONTENT_LENGTH) String length, InputStream body) {
        MedImagePrincipal who = Requests.principal(sc);
        CopyCheckService.Verification v = Upload.of(reprDigest, length, body, clock).receive(queue, () -> { }, b -> {
            Upload.File file = b.read(() -> checks.refused(who, AuditEventType.VERIFICATION));
            return check(who, AuditEventType.VERIFICATION, () -> checks.verify(who, file.bytes(), file.sha256(), sink(who)));
        });
        return Response.accepted(json(v)).header(HttpHeaders.LOCATION, "/api/verifications/" + v.id()).build();
    }

    @GET
    @Path("/verifications/{traitementId}")
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed({Roles.SPECIALISTE, Roles.RESPONSABLE_SECURITE})
    public String lireVerification(@Context SecurityContext sc, @PathParam("traitementId") String id) {
        return json(checks.verification(Requests.principal(sc), Requests.id(id)).orElseThrow(NotFoundException::new));
    }

    /** Sans habilitation, le corps est jeté sans être lu, et la réponse est celle d'une copie sans lien. */
    @POST
    @Path("/extractions-lien")
    @Consumes(DICOM)
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed(Roles.CLINICIEN)
    @RequireRecentAuth
    public String extraireLien(@Context SecurityContext sc, @HeaderParam("Repr-Digest") String reprDigest,
                               @HeaderParam(HttpHeaders.CONTENT_LENGTH) String length, InputStream body) {
        MedImagePrincipal who = Requests.principal(sc);
        return Upload.of(reprDigest, length, body, clock).receive(queue, () -> {
            if (!checks.mayExtract(who)) {
                throw new NotFoundException();
            }
        }, b -> {
            Upload.File file = b.read(() -> checks.refused(who, AuditEventType.EXTRACTION));
            UUID reference = check(who, AuditEventType.EXTRACTION, () -> {
                try {
                    return checks.extract(who, file.bytes(), sink(who)).orElseThrow(NotFoundException::new);
                } catch (DicomRejectedException e) {
                    throw new ClientErrorException(UNPROCESSABLE);
                }
            });
            return Json.createObjectBuilder().add("reference", reference.toString())
                    .add("sha256", HexFormat.of().formatHex(file.sha256())).build().toString();
        });
    }

    /** {@code imageId} : image d'origine, désignée par la personne ; la copie suspecte n'a pas à être au registre. */
    @POST
    @Path("/analyses")
    @Consumes(DICOM)
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed(Roles.RESPONSABLE_SECURITE)
    @RequireRecentAuth
    public Response analyser(@Context SecurityContext sc, @QueryParam("imageId") String imageId,
                             @HeaderParam("Repr-Digest") String reprDigest,
                             @HeaderParam(HttpHeaders.CONTENT_LENGTH) String length, InputStream body) {
        MedImagePrincipal who = Requests.principal(sc);
        if (imageId == null) {
            throw new BadRequestException();
        }
        UUID image = Requests.id(imageId);
        CopyCheckService.Analysis a = Upload.of(reprDigest, length, body, clock).receive(queue, () -> { }, b -> {
            CopyCheckService.Origin origin = check(who, AuditEventType.ANALYSIS, () -> checks.origin(who, image)).orElseThrow(NotFoundException::new);
            Upload.File file = b.read(() -> checks.refused(who, AuditEventType.ANALYSIS));
            return check(who, AuditEventType.ANALYSIS, () -> {
                try {
                    return checks.analyze(who, origin, file.bytes(), file.sha256(), sink(who));
                } catch (DicomRejectedException e) {
                    throw new ClientErrorException(UNPROCESSABLE);
                }
            });
        });
        return Response.accepted(json(a)).header(HttpHeaders.LOCATION, "/api/analyses/" + a.id()).build();
    }

    @GET
    @Path("/analyses/{traitementId}")
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed(Roles.RESPONSABLE_SECURITE)
    public String lireAnalyse(@Context SecurityContext sc, @PathParam("traitementId") String id) {
        return json(checks.analysis(Requests.principal(sc), Requests.id(id)).orElseThrow(NotFoundException::new));
    }

    // ---------------------------------------------------------------------------------------------- réponses

    private static String json(CopyCheckService.Verification v) {
        JsonObjectBuilder out = Json.createObjectBuilder().add("id", v.id().toString()).add("etat", "termine")
                .add("verdict", v.conformant() ? "conforme" : "non_conforme");
        if (v.reason() != null) {
            out.add("motif", v.reason());
        }
        return out.add("sha256", HexFormat.of().formatHex(v.sha256())).build().toString();
    }

    private static String json(CopyCheckService.Analysis a) {
        JsonArrayBuilder accused = Json.createArrayBuilder();
        a.accused().forEach(x -> accused.add(Json.createObjectBuilder().add("destinataireId", x.recipientId().toString())
                .add("libelle", x.label()).add("score", x.score()).add("confiance", x.confidence())));
        JsonObjectBuilder out = Json.createObjectBuilder().add("id", a.id().toString()).add("etat", "termine")
                .add("resultat", a.outcome());
        if (a.threshold() != null) {
            out.add("seuil", a.threshold());
        }
        return out.add("accuses", accused).add("sha256", HexFormat.of().formatHex(a.sha256())).build().toString();
    }

    /** Calcul dans une place réservée ; arrêté par son délai, il est inscrit au journal avant le 503. */
    private <T> T check(MedImagePrincipal who, AuditEventType type, Supplier<T> work) {
        try {
            return queue.check(work);
        } catch (ProcessingTimeoutException e) {
            checks.timedOut(who, type);
            throw e;
        }
    }

    private DicomAuditAdapter sink(MedImagePrincipal who) {
        return new DicomAuditAdapter(audit(), who.tid(), who.sub(), clock);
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
