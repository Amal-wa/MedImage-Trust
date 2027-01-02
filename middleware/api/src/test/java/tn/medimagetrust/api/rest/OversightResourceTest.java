package tn.medimagetrust.api.rest;

import jakarta.json.Json;
import jakarta.json.JsonObject;
import jakarta.ws.rs.BadRequestException;
import jakarta.ws.rs.NotFoundException;
import jakarta.ws.rs.core.Response;
import jakarta.ws.rs.core.SecurityContext;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import tn.medimagetrust.api.data.AuditLogRow;
import tn.medimagetrust.api.journal.AlertStatus;
import tn.medimagetrust.api.journal.JournalSearch;
import tn.medimagetrust.api.journal.JournalService;
import tn.medimagetrust.api.keys.KeyRegistryService;
import tn.medimagetrust.api.keys.RevocationReason;
import tn.medimagetrust.api.policy.PolicyService;
import tn.medimagetrust.api.policy.TenantParameter;
import tn.medimagetrust.audit.AlertRule;
import tn.medimagetrust.audit.EventType;
import tn.medimagetrust.audit.ProblemKind;
import tn.medimagetrust.audit.VerificationReport;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.security.TokenSecurityContext;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.OptionalLong;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

/** Formes acceptées et refusées par les ressources du journal, des alertes, des réglages et des clés. */
@DisplayName("Journal, alertes, réglages, clés : analyse des demandes, avant toute lecture")
class OversightResourceTest {

    private static final UUID TENANT = UUID.fromString("6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04");
    private static final SecurityContext OFFICER = new TokenSecurityContext(new MedImagePrincipal("u-1", TENANT,
            java.util.Set.of(Roles.RESPONSABLE_SECURITE), null, null, List.of(), "jti"), true);

    private final List<Object> reached = new ArrayList<>();

    private final JournalService service = new JournalService() {
        @Override
        public Entries entries(UUID tenant, JournalSearch search) {
            reached.add(search);
            assertEquals(TENANT, tenant);
            return new Entries(List.of(row(8, "AUTH_FAILURE", "DENIED", "-")), OptionalLong.of(8));
        }

        @Override
        public Alerts qualifiedAlerts(UUID tenant, JournalSearch search, AlertStatus status) {
            reached.add(search);
            return new Alerts(List.of(
                    new RaisedAlert(row(9, "ALERT_RAISED", "SUCCESS", "A1"), AlertRule.A1, Optional.of("u-9")),
                    new RaisedAlert(row(7, "ALERT_RAISED", "SUCCESS", "SERVICE_NOT_CONFIGURED:active_kek"),
                            AlertRule.SERVICE_NOT_CONFIGURED, Optional.empty())), OptionalLong.empty());
        }

        @Override
        public VerificationReport verifyOnDemand(UUID tenant, String actor) {
            return new VerificationReport(false, 12, 2, List.of(
                    new VerificationReport.Problem(ProblemKind.HASH_MISMATCH, 5, "détail interne"),
                    new VerificationReport.Problem(ProblemKind.ANCHOR_MISSING, -1, "détail interne")));
        }
    };
    private final JournalResource journal = new JournalResource(service);
    private final AlertResource alerts = new AlertResource(service);

    private static AuditLogRow row(long seq, String type, String result, String resource) {
        AuditLogRow row = new AuditLogRow();
        row.seq = seq;
        row.tsMs = Instant.parse("2026-12-01T10:00:00Z").toEpochMilli();
        row.type = type;
        row.actor = "u-9";
        row.resource = resource;
        row.result = result;
        row.corr = "corr-1";
        return row;
    }

    private static JsonObject json(String text) {
        return Json.createReader(new StringReader(text)).readObject();
    }

    private static InputStream body(String text) {
        return new ByteArrayInputStream(text.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    @DisplayName("Curseur et filtres absents : première page, aucun filtre")
    void firstPage() {
        JsonObject page = json(journal.lireJournal(OFFICER, null, null, null, null, null, null));
        assertEquals(new JournalSearch(JournalSearch.START, 50, null, null, null, Instant.EPOCH, Requests.LATEST),
                reached.getFirst());
        assertEquals("8", page.getString("suivant"));
        JsonObject entry = page.getJsonArray("elements").getJsonObject(0);
        assertEquals("8", entry.getString("id"));
        assertEquals("2026-12-01T10:00:00Z", entry.getString("horodatage"));
        assertEquals("refus", entry.getString("resultat"));
        assertEquals("corr-1", entry.getString("correlationId"));
    }

    @Test
    @DisplayName("Curseur et filtres valides : transmis tels quels")
    void validFilters() {
        journal.lireJournal(OFFICER, "AUTH_FAILURE", "corr-1", "2026-12-01T00:00:00Z", "2026-12-02T00:00:00Z", "8", "10");
        alerts.listerAlertes(OFFICER, "A1B", null, null, "9007199254740991", "100", null);
        assertEquals(List.of(new JournalSearch(8, 10, EventType.AUTH_FAILURE, null, "corr-1",
                        Instant.parse("2026-12-01T00:00:00Z"), Instant.parse("2026-12-02T00:00:00Z")),
                new JournalSearch(9007199254740991L, 100, EventType.ALERT_RAISED, AlertRule.A1B, null, Instant.EPOCH,
                        Requests.LATEST)), reached);
    }

    @Tag("SEC-A08")
    @ParameterizedTest
    @ValueSource(strings = {"", " ", "0", "-1", "+8", "08", "8 ", "1e3", "0x10", "8 OR 1=1", "8;DROP TABLE audit_log",
            "9999999999999999999999", "99999999999999999", "\u0661", "8\n", "null"})
    @DisplayName("Curseur piégé : 400 net, aucune lecture")
    void trappedCursor(String cursor) {
        assertThrows(BadRequestException.class, () -> journal.lireJournal(OFFICER, null, null, null, null, cursor, null));
        assertThrows(BadRequestException.class, () -> alerts.listerAlertes(OFFICER, null, null, null, cursor, null, null));
        assertEquals(List.of(), reached);
    }

    @Tag("SEC-A08")
    @ParameterizedTest
    @ValueSource(strings = {"", "x", "a1", "A8", "ALERT_RAISED' OR '1'='1", "2026-12-01", "+10000-01-01T00:00:00Z",
            "1969-12-31T23:59:59Z", "2026-13-01T00:00:00Z", "%", "corr 1", "corr'1"})
    @DisplayName("Filtre piégé : 400 net, aucune lecture")
    void trappedFilters(String value) {
        assertThrows(BadRequestException.class, () -> journal.lireJournal(OFFICER, value, null, null, null, null, null));
        assertThrows(BadRequestException.class, () -> journal.lireJournal(OFFICER, null, null, value, null, null, null));
        assertThrows(BadRequestException.class, () -> journal.lireJournal(OFFICER, null, null, null, value, null, null));
        assertThrows(BadRequestException.class, () -> alerts.listerAlertes(OFFICER, value, null, null, null, null, null));
        assertThrows(BadRequestException.class, () -> journal.lireJournal(OFFICER, null, null, null, null, null, value));
        if (!value.matches("[A-Za-z0-9-]+")) {
            assertThrows(BadRequestException.class,
                    () -> journal.lireJournal(OFFICER, null, value, null, null, null, null));
        }
        assertEquals(List.of(), reached);
    }

    @Test
    @DisplayName("Alertes : règle, gravité, précision ; acteur absent s'il est inconnu")
    void alertRows() {
        JsonObject page = json(alerts.listerAlertes(OFFICER, null, null, null, null, null, null));
        assertFalse(page.containsKey("suivant"));
        JsonObject first = page.getJsonArray("elements").getJsonObject(0);
        assertEquals("A1", first.getString("regle"));
        assertEquals("moyenne", first.getString("gravite"));
        assertEquals("u-9", first.getString("acteur"));
        assertNull(first.get("detail"));
        JsonObject second = page.getJsonArray("elements").getJsonObject(1);
        assertEquals("active_kek", second.getString("detail"));
        assertNull(second.get("acteur"));
    }

    @Test
    @DisplayName("Quotas : bornes contrôlées avant toute écriture ; valeur et bornes rendues")
    void quotas() {
        ParameterResource resource = new ParameterResource(new PolicyService() {
            @Override
            public int setQuota(MedImagePrincipal who, tn.medimagetrust.common.limit.ImportQuota quota, int value) {
                reached.add(quota.column() + "=" + value);
                return value;
            }
        });
        for (String bad : List.of("0", "2001", "-1", "1e3", "01", "+5", " 5", "oui", "99999999999", "")) {
            assertThrows(BadRequestException.class, () -> resource.modifierParametre(OFFICER, "import_fichiers_compte",
                    body("{\"valeur\":\"" + bad + "\"}")), bad);
        }
        assertThrows(BadRequestException.class, () -> resource.modifierParametre(OFFICER, "import_volume_compte",
                body("{\"valeur\":\"79\"}")), "moins que le plus gros fichier accepté");
        assertEquals(List.of(), reached);
        JsonObject set = json(resource.modifierParametre(OFFICER, "import_fichiers_compte", body("{\"valeur\":\"500\"}")));
        assertEquals("500", set.getString("valeur"));
        assertEquals(1, set.getInt("minimum"));
        assertEquals(2000, set.getInt("maximum"));
        assertEquals(List.of("import_files_account=500"), reached);
    }

    @ParameterizedTest
    @EnumSource(AlertRule.class)
    @DisplayName("Chaque règle a une gravité du contrat")
    void severities(AlertRule rule) {
        assertEquals(true, List.of("haute", "moyenne", "basse").contains(AlertResource.severity(rule)));
    }

    @Test
    @DisplayName("Vérification : nature et numéro des anomalies, aucun détail interne")
    void verification() {
        String text = journal.verifierChaine(OFFICER);
        JsonObject report = json(text);
        assertFalse(report.getBoolean("valide"));
        assertEquals(12, report.getInt("entrees"));
        assertEquals("5", report.getJsonArray("anomalies").getJsonObject(0).getString("entree"));
        assertFalse(report.getJsonArray("anomalies").getJsonObject(1).containsKey("entree"));
        assertFalse(text.contains("interne"));
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"{}", "[]", "{\"valeur\":true}", "{\"valeur\":\"on\"}", "{\"valeur\":\"oui\",\"tenant\":\"x\"}",
            "{\"valeur\":\"oui\",\"valeur\":\"non\"}", "{\"valeur\":\"oui\"} "  + "x"})
    @DisplayName("Réglage : corps d'une autre forme refusé, rien n'est écrit")
    void badParameter(String text) {
        ParameterResource resource = new ParameterResource(new PolicyService() {
            @Override
            public boolean set(MedImagePrincipal who, TenantParameter parameter, boolean value) {
                reached.add(parameter);
                return value;
            }
        });
        assertThrows(BadRequestException.class, () -> resource.modifierParametre(OFFICER, "emission_degradee",
                text == null ? null : body(text)));
        assertThrows(NotFoundException.class, () -> resource.modifierParametre(OFFICER, "degraded_emission_allowed",
                body("{\"valeur\":\"oui\"}")), "nom de colonne");
        assertEquals(List.of(), reached);
        assertEquals("non", json(resource.modifierParametre(OFFICER, "emission_degradee", body("{\"valeur\":\"non\"}")))
                .getString("valeur"));
        assertEquals(List.of(TenantParameter.DEGRADED_EMISSION), reached);
    }

    @Test
    @DisplayName("Clés : kid et motif fermés ; conflit 409, limite 429 avec délai, kid inconnu 404")
    void keys() {
        Map<Integer, RuntimeException> failures = Map.of(1, new KeyRegistryService.KeyConflictException(),
                2, new KeyRegistryService.KeyLimitException());
        KeyResource resource = new KeyResource(new KeyRegistryService() {
            @Override
            public boolean known(MedImagePrincipal who, int kid) {
                return kid != 3;
            }

            @Override
            public int create(MedImagePrincipal who, Optional<Integer> replaces) {
                reached.add(replaces);
                if (failures.containsKey(replaces.orElse(0))) {
                    throw failures.get(replaces.orElse(0));
                }
                return 1004;
            }

            @Override
            public boolean revoke(MedImagePrincipal who, int kid, RevocationReason reason) {
                reached.add(reason);
                return kid != 3;
            }
        });
        Response created = resource.creerCle(OFFICER);
        assertEquals(201, created.getStatus());
        assertEquals("{\"kid\":1004}", created.getEntity());
        assertEquals(201, resource.renouvelerCle(OFFICER, "1002").getStatus());
        assertEquals(409, resource.renouvelerCle(OFFICER, "1").getStatus());
        Response limited = resource.renouvelerCle(OFFICER, "2");
        assertEquals(429, limited.getStatus());
        assertEquals("3600", limited.getHeaderString("Retry-After"));
        assertEquals(List.of(Optional.empty(), Optional.of(1002), Optional.of(1), Optional.of(2)), reached);
        reached.clear();

        for (String kid : List.of("", "0", "-1", "65536", "99999", "1002x", "3")) {
            assertThrows(NotFoundException.class, () -> resource.renouvelerCle(OFFICER, kid), kid);
        }
        for (String text : List.of("{}", "{\"motif\":\"perdue\"}", "{\"motif\":\"autre\",\"revoqueeLe\":\"2020-01-01T00:00:00Z\"}")) {
            assertThrows(BadRequestException.class, () -> resource.revoquerCle(OFFICER, "1002", body(text)), text);
        }
        assertEquals(List.of(), reached);
        assertThrows(NotFoundException.class, () -> resource.revoquerCle(OFFICER, "3", body("{\"motif\":\"autre\"}")));
        assertEquals(200, resource.revoquerCle(OFFICER, "1002", body("{\"motif\":\"compromission\"}")).getStatus());
        assertEquals(List.of(RevocationReason.OTHER, RevocationReason.COMPROMISE), reached);
    }
}
