package tn.medimagetrust.api.rest;

import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.json.Json;
import jakarta.json.JsonArrayBuilder;
import jakarta.json.JsonObjectBuilder;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.SecurityContext;
import tn.medimagetrust.api.data.AuditLogRow;
import tn.medimagetrust.api.journal.JournalSearch;
import tn.medimagetrust.api.journal.JournalService;
import tn.medimagetrust.audit.EventType;
import tn.medimagetrust.audit.VerificationReport;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.web.NoStore;

import java.time.Clock;
import java.time.Instant;

/** {@code /api/journal} : journal d'audit chaîné de l'établissement (CU10), en lecture seule, et sa vérification. */
@Path("/journal")
@NoStore
@RolesAllowed(Roles.RESPONSABLE_SECURITE)
public class JournalResource {

    /** Anomalies citées dans la réponse ; leur nombre total est au journal. */
    private static final int SHOWN_PROBLEMS = 20;

    @Inject
    JournalService journal;

    /** Ressource gérée par le serveur. */
    public JournalResource() {
    }

    /** Service donné (tests). */
    JournalResource(JournalService journal) {
        this.journal = journal;
    }

    @GET
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed(Roles.RESPONSABLE_SECURITE)
    public String lireJournal(@Context SecurityContext sc, @QueryParam("type") String type,
                              @QueryParam("correlation") String correlation, @QueryParam("depuis") String from,
                              @QueryParam("jusqua") String to, @QueryParam("curseur") String cursor,
                              @QueryParam("taille") String size) {
        JournalSearch search = new JournalSearch(Requests.entry(cursor), Requests.size(size),
                Requests.constant(EventType.class, type), null, Requests.correlation(correlation),
                Requests.instant(from, Instant.EPOCH), Requests.instant(to, Requests.LATEST));
        JournalService.Entries page = journal.entries(Requests.principal(sc).tid(), search);
        JsonArrayBuilder rows = Json.createArrayBuilder();
        page.rows().forEach(row -> rows.add(json(row)));
        JsonObjectBuilder out = Json.createObjectBuilder().add("elements", rows);
        page.next().ifPresent(next -> out.add("suivant", Long.toString(next)));
        return out.build().toString();
    }

    @POST
    @Path("/verification")
    @Produces(MediaType.APPLICATION_JSON)
    @RolesAllowed(Roles.RESPONSABLE_SECURITE)
    public String verifierChaine(@Context SecurityContext sc) {
        MedImagePrincipal who = Requests.principal(sc);
        VerificationReport report = journal.verifyOnDemand(who.tid(), who.sub());
        JsonArrayBuilder problems = Json.createArrayBuilder();
        report.problems().stream().limit(SHOWN_PROBLEMS).forEach(p -> {
            JsonObjectBuilder problem = Json.createObjectBuilder().add("nature", p.kind().name());
            if (p.seq() >= 0) {
                problem.add("entree", Long.toString(p.seq()));
            }
            problems.add(problem);
        });
        return Json.createObjectBuilder().add("valide", report.ok())
                .add("verifieeLe", Clock.systemUTC().instant().toString()).add("entrees", report.entriesChecked())
                .add("ancrages", report.anchorsChecked()).add("anomalies", problems).build().toString();
    }

    private static JsonObjectBuilder json(AuditLogRow row) {
        return Json.createObjectBuilder().add("id", Long.toString(row.seq))
                .add("horodatage", Instant.ofEpochMilli(row.tsMs).toString()).add("type", row.type)
                .add("acteur", row.actor).add("ressource", row.resource)
                .add("resultat", switch (row.result) {
                    case "SUCCESS" -> "succes";
                    case "DENIED" -> "refus";
                    default -> "echec";
                }).add("correlationId", row.corr);
    }
}
