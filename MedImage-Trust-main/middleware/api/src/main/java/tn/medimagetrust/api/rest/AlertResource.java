package tn.medimagetrust.api.rest;

import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.json.Json;
import jakarta.json.JsonArrayBuilder;
import jakarta.json.JsonObjectBuilder;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.SecurityContext;
import tn.medimagetrust.api.journal.JournalSearch;
import tn.medimagetrust.api.journal.JournalService;
import tn.medimagetrust.audit.AlertRule;
import tn.medimagetrust.audit.EventType;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.web.NoStore;

import java.time.Instant;

/**
 * {@code /api/alertes} : alertes de l'établissement (SEC07), lues dans la chaîne d'audit et non en mémoire : un arrêt du
 * serveur n'en perd aucune, et une alerte effacée rompt la chaîne.
 */
@Path("/alertes")
@NoStore
@RolesAllowed(Roles.RESPONSABLE_SECURITE)
public class AlertResource {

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
                                @QueryParam("curseur") String cursor, @QueryParam("taille") String size) {
        JournalSearch search = new JournalSearch(Requests.entry(cursor), Requests.size(size), EventType.ALERT_RAISED,
                Requests.constant(AlertRule.class, rule), null, Requests.instant(from, Instant.EPOCH),
                Requests.instant(to, Requests.LATEST));
        JournalService.Alerts page = journal.alerts(Requests.principal(sc).tid(), search);
        JsonArrayBuilder rows = Json.createArrayBuilder();
        page.rows().forEach(alert -> rows.add(json(alert)));
        JsonObjectBuilder out = Json.createObjectBuilder().add("elements", rows);
        page.next().ifPresent(next -> out.add("suivant", Long.toString(next)));
        return out.build().toString();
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
        return out;
    }

    /** Haute : preuve, journal ou compte peut-être compromis, ou patient privé d'une copie. Moyenne : à examiner. */
    static String severity(AlertRule rule) {
        return switch (rule) {
            case A1B, A3, A6, A7, ANCHOR_FAILURE, SAME_ORIGIN_ACTIVATION, KEY_NOT_EXPORTED, ORIGIN_FAILURES,
                 SUCCESS_AFTER_FAILURES, EMISSION_LIMITED -> "haute";
            case A1, A2, A4, A5, VERIFICATION_STALE, DEGRADED_EMISSION, SERVICE_NOT_CONFIGURED,
                 ORPHAN_FILES, LIMIT_EXCEEDED -> "moyenne";
        };
    }
}
