package tn.medimagetrust.api.rest;

import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.json.Json;
import jakarta.json.JsonArrayBuilder;
import jakarta.json.JsonObject;
import jakarta.json.JsonObjectBuilder;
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
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.SecurityContext;
import tn.medimagetrust.api.data.AlertQualificationRow;
import tn.medimagetrust.api.journal.AlertStatus;
import tn.medimagetrust.api.journal.JournalSearch;
import tn.medimagetrust.api.journal.JournalService;
import tn.medimagetrust.audit.AlertRule;
import tn.medimagetrust.audit.EventType;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.token.StrictJson;
import tn.medimagetrust.common.web.NoStore;

import java.io.IOException;
import java.io.InputStream;
import java.time.Instant;
import java.util.Set;

/**
 * {@code /api/alertes} : alertes de l'établissement (SEC07), lues dans la chaîne d'audit et non en mémoire : un arrêt du
 * serveur n'en perd aucune, et une alerte effacée rompt la chaîne. Leur qualification (BF10, CU10) s'ajoute dans une table à
 * part : aucune opération ne modifie ni ne supprime une entrée du journal.
 */
@Path("/alertes")
@NoStore
@RolesAllowed(Roles.RESPONSABLE_SECURITE)
public class AlertResource {

    /** Longueur maximale du commentaire, en caractères Unicode, comme la base. */
    private static final int MAX_COMMENT = 500;
    /** Un commentaire de 500 caractères, tous échappés en JSON, tient dans ce corps. */
    private static final int MAX_BODY_BYTES = 8_192;

    @Inject
    JournalService journal;

    /** Ressource gérée par le serveur. */
    public AlertResource() {
    }

    /** Service donné (tests). */
    AlertResource(JournalService journal) {
        this.journal = journal;
    }

    @GET
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed(Roles.RESPONSABLE_SECURITE)
    public String listerAlertes(@Context SecurityContext sc, @QueryParam("regle") String rule,
                                @QueryParam("depuis") String from, @QueryParam("jusqua") String to,
                                @QueryParam("curseur") String cursor, @QueryParam("taille") String size,
                                @QueryParam("statut") String status) {
        JournalSearch search = new JournalSearch(Requests.entry(cursor), Requests.size(size), EventType.ALERT_RAISED,
                Requests.constant(AlertRule.class, rule), null, Requests.instant(from, Instant.EPOCH),
                Requests.instant(to, Requests.LATEST));
        AlertStatus wanted = status == null ? null : AlertStatus.of(status).orElseThrow(BadRequestException::new);
        JournalService.Alerts page = journal.qualifiedAlerts(Requests.principal(sc).tid(), search, wanted);
        JsonArrayBuilder rows = Json.createArrayBuilder();
        page.rows().forEach(alert -> rows.add(json(alert)));
        JsonObjectBuilder out = Json.createObjectBuilder().add("elements", rows);
        page.next().ifPresent(next -> out.add("suivant", Long.toString(next)));
        return out.build().toString();
    }

    /** Alerte inconnue, numéro mal formé, entrée d'un autre type ou d'un autre établissement : même 404. */
    @POST
    @Path("/{id}/qualification")
    @Consumes(MediaType.APPLICATION_JSON)
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed(Roles.RESPONSABLE_SECURITE)
    public Response qualifierAlerte(@Context SecurityContext sc, @PathParam("id") String id, InputStream body) {
        MedImagePrincipal who = Requests.principal(sc);
        long alert = Requests.entryId(id);
        Demand demand = demand(body);
        AlertQualificationRow saved = journal.qualify(who.tid(), alert, demand.status(), demand.comment(), who.sub())
                .orElseThrow(NotFoundException::new);
        return Response.status(Response.Status.CREATED).entity(json(saved).build().toString()).build();
    }

    /** Qualification demandée ; commentaire {@code null} s'il est absent ou vide. */
    private record Demand(AlertStatus status, String comment) {
    }

    /** {@code {"statut":"…","commentaire":"…"}}, commentaire facultatif, rien d'autre ; toute autre forme : 400. */
    private static Demand demand(InputStream body) {
        try {
            JsonObject json = StrictJson.object(body == null ? null : body.readNBytes(MAX_BODY_BYTES + 1), MAX_BODY_BYTES);
            AlertStatus status = AlertStatus.of(StrictJson.string(json, "statut"))
                    .filter(s -> s != AlertStatus.AUCUN).orElseThrow(BadRequestException::new);
            String comment = StrictJson.optionalString(json, "commentaire");
            if (!Set.of("statut", "commentaire").containsAll(json.keySet()) || comment != null && !storable(comment)) {
                throw new BadRequestException();
            }
            return new Demand(status, comment == null || comment.isBlank() ? null : comment);
        } catch (IOException | IllegalArgumentException e) {
            throw new BadRequestException();
        }
    }

    /** Assez court, et sans caractère que PostgreSQL refuse (U+0000, demi-codet isolé). */
    private static boolean storable(String text) {
        return text.codePointCount(0, text.length()) <= MAX_COMMENT
                && text.codePoints().noneMatch(c -> c == 0 || c >= Character.MIN_SURROGATE && c <= Character.MAX_SURROGATE);
    }

    private static JsonObjectBuilder json(AlertQualificationRow row) {
        JsonObjectBuilder out = Json.createObjectBuilder().add("statut", row.status);
        if (row.comment == null) {
            out.addNull("commentaire");
        } else {
            out.add("commentaire", row.comment);
        }
        return out.add("auteur", row.author).add("horodatage", row.qualifiedAt.toString());
    }

    private static JsonObjectBuilder json(JournalService.RaisedAlert alert) {
        JsonObjectBuilder out = Json.createObjectBuilder().add("id", Long.toString(alert.row().seq))
                .add("regle", alert.rule().name())
                .add("horodatage", Instant.ofEpochMilli(alert.row().tsMs).toString())
                .add("gravite", severity(alert.rule())).add("correlationId", alert.row().corr);
        alert.actor().ifPresent(actor -> out.add("acteur", actor));
        int detail = alert.row().resource.indexOf(':');
        if (detail >= 0) {
            out.add("detail", alert.row().resource.substring(detail + 1));
        }
        alert.repeats().ifPresent(repeats -> out.add("occurrences", repeats.occurrences())
                .add("derniereFois", repeats.last().toString()));
        out.add("qualification", alert.qualification().filter(q -> !AlertStatus.AUCUN.code().equals(q.status))
                .<JsonValue>map(q -> json(q).build()).orElse(JsonValue.NULL));
        return out;
    }

    /** Haute : preuve, journal ou compte peut-être compromis, ou patient privé d'une copie. Moyenne : à examiner. */
    static String severity(AlertRule rule) {
        return switch (rule) {
            case A1B, A3, A6, A7, ANCHOR_FAILURE, SAME_ORIGIN_ACTIVATION, KEY_NOT_EXPORTED, ORIGIN_FAILURES,
                 SUCCESS_AFTER_FAILURES, EMISSION_LIMITED, SERVER_ERRORS, QUEUE_SATURATED -> "haute";
            case A1, A2, A4, A5, VERIFICATION_STALE, DEGRADED_EMISSION, SERVICE_NOT_CONFIGURED,
                 ORPHAN_FILES, LIMIT_EXCEEDED, REJECTIONS_SURGE, RESTORE_TEST_STALE -> "moyenne";
        };
    }
}
