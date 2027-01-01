package tn.medimagetrust.api.rest;

import jakarta.annotation.Priority;
import jakarta.json.Json;
import jakarta.json.JsonObject;
import jakarta.json.JsonValue;
import jakarta.ws.rs.Priorities;
import jakarta.ws.rs.container.ContainerRequestContext;
import jakarta.ws.rs.container.ContainerRequestFilter;
import jakarta.ws.rs.ext.Provider;
import org.jboss.resteasy.mock.MockDispatcherFactory;
import org.jboss.resteasy.mock.MockHttpRequest;
import org.jboss.resteasy.mock.MockHttpResponse;
import org.jboss.resteasy.plugins.interceptors.RoleBasedSecurityFeature;
import org.jboss.resteasy.spi.Dispatcher;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.medimagetrust.api.TestPlatform;
import tn.medimagetrust.api.data.PostgresAuditStore;
import tn.medimagetrust.api.journal.AnchorVolumes;
import tn.medimagetrust.api.journal.JournalService;
import tn.medimagetrust.audit.AuditEvent;
import tn.medimagetrust.audit.EventType;
import tn.medimagetrust.audit.Result;
import tn.medimagetrust.common.error.WebApplicationExceptionMapper;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.common.security.TokenSecurityContext;

import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.sql.SQLException;
import java.time.Clock;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.TreeSet;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Qualification des alertes, par la vraie ressource et ses filtres de droits, avec le rôle SQL réel d'api. */
@Tag("postgres")
@Tag("BF10")
@DisplayName("BF10 : qualification des alertes, hors du journal")
class AlertQualificationPostgresTest {

    private static TestPlatform platform;

    @TempDir
    Path dir;
    private MedImagePrincipal officer;
    private MedImagePrincipal stranger;
    private MedImagePrincipal who;
    private Dispatcher dispatcher;

    @BeforeAll
    static void open() throws Exception {
        platform = new TestPlatform();
    }

    @AfterAll
    static void close() throws Exception {
        platform.close();
    }

    @BeforeEach
    void prepare() throws Exception {
        platform.reset(dir);
        officer = TestPlatform.principal(platform.bareSite(), Roles.RESPONSABLE_SECURITE);
        stranger = TestPlatform.principal(platform.bareSite(), Roles.RESPONSABLE_SECURITE);
        who = officer;
        dispatcher = MockDispatcherFactory.createDispatcher();
        var providers = dispatcher.getProviderFactory();
        providers.register(new AccessMatrixFeature());
        providers.register(new RoleBasedSecurityFeature());
        providers.register(new Login());
        providers.register(new AccessMatrixFilter(() -> Optional.of(platform.chain()), Clock.systemUTC()));
        providers.register(new WebApplicationExceptionMapper());
        dispatcher.getRegistry().addSingletonResource(new AlertResource(new JournalService(platform.api, platform.keks,
                new AnchorVolumes(platform.files(), name -> null), Clock.systemUTC())));
    }

    // ------------------------------------------------------------------------------------------------ aides

    private static long write(MedImagePrincipal site, EventType type, String resource) {
        return new PostgresAuditStore(platform.api, site.tid()).appendNext(
                new AuditEvent(Instant.now(), type, "system", resource, Result.SUCCESS, "corr-1")).seq();
    }

    private static long alert(MedImagePrincipal site) {
        return write(site, EventType.ALERT_RAISED, "A1");
    }

    private MockHttpResponse send(MockHttpRequest request) {
        MockHttpResponse response = new MockHttpResponse();
        dispatcher.invoke(request, response);
        return response;
    }

    private MockHttpResponse qualify(Object id, String json) throws Exception {
        return send(MockHttpRequest.post("http://localhost/alertes/" + id + "/qualification")
                .content(json.getBytes(StandardCharsets.UTF_8)).header("Content-Type", "application/json"));
    }

    private MockHttpResponse get(String query) throws Exception {
        return send(MockHttpRequest.get("http://localhost/alertes" + query));
    }

    private static JsonObject json(MockHttpResponse response) throws Exception {
        return Json.createReader(new StringReader(response.getContentAsString())).readObject();
    }

    private List<JsonObject> list(String query) throws Exception {
        MockHttpResponse response = get(query);
        assertEquals(200, response.getStatus());
        return json(response).getJsonArray("elements").getValuesAs(JsonObject.class);
    }

    private List<Long> numbers(String query) throws Exception {
        return list(query).stream().map(a -> Long.valueOf(a.getString("id"))).toList();
    }

    /** Corps d'un refus sans son numéro de corrélation, propre à chaque requête. */
    private static String refusal(int status, MockHttpResponse response) throws Exception {
        assertEquals(status, response.getStatus());
        assertEquals("application/problem+json", String.valueOf(response.getOutputHeaders().getFirst("Content-Type"))
                .split(";")[0]);
        return response.getContentAsString().replaceAll(",?\"correlationId\":\"[^\"]*\"", "");
    }

    private static String body(String status, String comment) {
        return Json.createObjectBuilder().add("statut", status).add("commentaire", comment).build().toString();
    }

    private static String rows(MedImagePrincipal site) throws Exception {
        return platform.value("SELECT count(*) FROM alerte_qualification WHERE tid = ?", site.tid());
    }

    // ------------------------------------------------------------------------------------------------ tests

    @Test
    @DisplayName("BF10 qualification enregistrée (201), puis relue dans la liste des alertes")
    void savedAndReadBF10() throws Exception {
        long seq = alert(officer);
        assertEquals(JsonValue.NULL, list("").getFirst().get("qualification"), "jamais qualifiée : null, pas absente");

        String comment = "Essai « légitime » <b>vérifié</b>\nau téléphone 🩺";
        MockHttpResponse response = qualify(seq, body("faux_positive", comment));
        assertEquals(201, response.getStatus());
        JsonObject saved = json(response);
        assertEquals(java.util.Set.of("statut", "commentaire", "auteur", "horodatage"), saved.keySet());
        assertEquals("faux_positive", saved.getString("statut"));
        assertEquals(comment, saved.getString("commentaire"));
        assertEquals(officer.sub(), saved.getString("auteur"));
        assertFalse(Instant.parse(saved.getString("horodatage")).isBefore(Instant.now().minusSeconds(60)));
        assertEquals(saved, list("").getFirst().getJsonObject("qualification"));

        // Commentaire absent ou vide : null dans les deux réponses.
        for (String none : List.of("{\"statut\":\"examinee\"}", body("examinee", "  "))) {
            assertEquals(JsonValue.NULL, json(qualify(seq, none)).get("commentaire"));
            assertEquals(JsonValue.NULL, list("").getFirst().getJsonObject("qualification").get("commentaire"));
        }
    }

    @Test
    @DisplayName("BF10 deux qualifications : la plus récente fait foi, la première est gardée")
    void latestWinsBF10() throws Exception {
        long seq = alert(officer);
        long other = alert(officer);
        assertEquals(201, qualify(seq, body("enquete_ouverte", "ouverte")).getStatus());
        assertEquals(201, qualify(seq, body("examinee", "close")).getStatus());
        List<JsonObject> alerts = list("");
        assertEquals(List.of(other, seq), numbers(""));
        assertEquals(JsonValue.NULL, alerts.getFirst().get("qualification"), "l'autre alerte n'est pas touchée");
        assertEquals("examinee", alerts.getLast().getJsonObject("qualification").getString("statut"));
        assertEquals("close", alerts.getLast().getJsonObject("qualification").getString("commentaire"));
        assertEquals("2", rows(officer));

        assertEquals(List.of(), numbers("?statut=enquete_ouverte"), "le filtre ne voit que la plus récente");
        assertEquals(List.of(seq), numbers("?statut=examinee"));
        assertEquals(List.of(other), numbers("?statut=aucun"));
        assertEquals(List.of(), numbers("?statut=examinee&regle=A7"), "filtres cumulés");
    }

    @Test
    @DisplayName("BF10 filtre par statut : pages sans trou ni doublon, au-delà d'un lot de lecture")
    void filterPagesBF10() throws Exception {
        List<Long> all = new ArrayList<>();
        for (int i = 0; i < 503; i++) {
            all.addFirst(alert(officer));
        }
        long oldest = all.removeLast();
        assertEquals(201, qualify(oldest, body("examinee", "")).getStatus());
        assertEquals(List.of(oldest), numbers("?statut=examinee&taille=1"));
        List<Long> read = new ArrayList<>();
        String cursor = "";
        do {
            JsonObject page = json(get("?statut=aucun&taille=100" + cursor));
            page.getJsonArray("elements").getValuesAs(JsonObject.class).forEach(a -> read.add(Long.valueOf(a.getString("id"))));
            cursor = page.containsKey("suivant") ? "&curseur=" + page.getString("suivant") : "";
        } while (!cursor.isEmpty());
        assertEquals(all, read);
    }

    @Test
    @DisplayName("BF10 qualifier ne modifie pas le journal : même nombre de lignes, même contenu")
    void journalUntouchedBF10() throws Exception {
        long seq = alert(officer);
        String count = "SELECT count(*) FROM audit_log";
        String content = "SELECT md5(string_agg(a::text, '|' ORDER BY tenant_id, seq)) FROM audit_log a";
        String rows = platform.value(count);
        String before = platform.value(content);
        assertEquals(201, qualify(seq, body("examinee", "vu")).getStatus());
        assertEquals(201, qualify(seq, body("enquete_ouverte", "à suivre")).getStatus());
        assertEquals(rows, platform.value(count));
        assertEquals(before, platform.value(content));
    }

    @Test
    @DisplayName("BF10 statut inconnu, commentaire de 501 caractères, corps mal formé : 400, rien d'enregistré")
    void badDemandsBF10() throws Exception {
        long seq = alert(officer);
        for (String bad : List.of(body("inconnu", "x"), body("aucun", "x"), body("EXAMINEE", "x"), body("", "x"),
                body("examinee", "é".repeat(501)), body("examinee", "🩺".repeat(501)), "{\"commentaire\":\"x\"}", "{}", "", "[]",
                "{\"statut\":1}", "{\"statut\":\"examinee\",\"commentaire\":7}", "{\"statut\":\"examinee\",\"auteur\":\"u-faux\"}",
                "{\"statut\":\"examinee\",\"statut\":\"examinee\"}", "{\"statut\":\"examinee\",\"commentaire\":\"\\u0000\"}",
                "{\"statut\":\"examinee\",\"commentaire\":\"\\ud800\"}")) {
            refusal(400, qualify(seq, bad));
        }
        for (String bad : List.of("", "inconnu", "EXAMINEE", "examinee%20")) {
            refusal(400, get("?statut=" + bad));
        }
        assertEquals("0", rows(officer));
        // Limite exacte, en caractères et non en octets, même échappés.
        assertEquals(201, qualify(seq, body("examinee", "🩺".repeat(500))).getStatus());
        assertEquals(201, qualify(seq, "{\"statut\":\"examinee\",\"commentaire\":\"" + "\\ud83e\\ude7a".repeat(500) + "\"}").getStatus());
    }

    @Test
    @DisplayName("BF10 alerte d'un autre établissement : même 404 qu'une alerte inexistante ; sa qualification reste invisible")
    void otherSiteBF10() throws Exception {
        alert(officer);
        write(officer, EventType.AUTH_FAILURE, "-");
        long notAlert = write(officer, EventType.AUTH_FAILURE, "-");
        write(stranger, EventType.AUTH_FAILURE, "-");
        write(stranger, EventType.AUTH_FAILURE, "-");
        write(stranger, EventType.AUTH_FAILURE, "-");
        long foreign = alert(stranger);
        assertNotEquals(notAlert, foreign);

        String unknown = refusal(404, qualify(999_999, body("examinee", "x")));
        for (Object id : List.of(foreign, notAlert, "0", "-1", "abc", "99999999999999999999", UUID.randomUUID())) {
            assertEquals(unknown, refusal(404, qualify(id, body("examinee", "x"))), id.toString());
        }
        assertEquals("0", rows(officer));
        assertEquals("0", rows(stranger));

        // Même numéro d'alerte dans les deux établissements : chacun ne lit que sa qualification.
        long mine = alert(officer);
        assertEquals(foreign, mine);
        who = stranger;
        assertEquals(201, qualify(foreign, body("enquete_ouverte", "chez l'autre")).getStatus());
        who = officer;
        assertEquals(JsonValue.NULL, list("").getFirst().get("qualification"));
        assertEquals(List.of(), numbers("?statut=enquete_ouverte"));
    }

    @Test
    @DisplayName("BF10 tout autre rôle que RESPONSABLE_SECURITE : 404 générique, rien d'enregistré")
    void otherRolesBF10() throws Exception {
        long seq = alert(officer);
        String unknown = refusal(404, qualify(999_999, body("examinee", "x")));
        int refused = 0;
        for (String role : new TreeSet<>(Roles.ALL)) {
            if (!Roles.RESPONSABLE_SECURITE.equals(role)) {
                who = TestPlatform.principal(officer.tid(), role);
                assertEquals(unknown, refusal(404, qualify(seq, body("examinee", "x"))), role);
                assertEquals(unknown, refusal(404, get("?statut=aucun")), role);
                refused++;
            }
        }
        assertEquals(Roles.ALL.size() - 1, refused);
        assertEquals("0", rows(officer));
    }

    @Test
    @DisplayName("BF10 api_app : lecture et ajout seulement ; UPDATE, DELETE et TRUNCATE refusés ; ajout seul pour tout rôle")
    void appendOnlyBF10() throws Exception {
        long seq = alert(officer);
        assertEquals(201, qualify(seq, body("examinee", "x")).getStatus());
        for (String sql : List.of("UPDATE alerte_qualification SET statut = 'aucun'", "DELETE FROM alerte_qualification",
                "TRUNCATE alerte_qualification",
                "INSERT INTO alerte_qualification (tid, alerte_seq, statut, auteur, horodatage) "
                        + "VALUES (medimage_current_tenant(), 1, 'examinee', 'u', '2020-01-01')")) {
            assertEquals("42501", state(assertThrows(RuntimeException.class, () -> platform.api.inTransaction(officer.tid(),
                    s -> s.createNativeMutationQuery(sql).executeUpdate()), sql)), sql);
        }
        // Ligne pour un autre établissement que celui de la session : refusée par la sécurité au niveau des lignes.
        assertEquals("42501", state(assertThrows(RuntimeException.class, () -> platform.api.inTransaction(officer.tid(),
                s -> s.createNativeMutationQuery("INSERT INTO alerte_qualification (tid, alerte_seq, statut, auteur) "
                        + "VALUES (CAST(:t AS uuid), 1, 'examinee', 'u')")
                        .setParameter("t", stranger.tid().toString()).executeUpdate()))));
        // Le refus vient des droits de api_app, et pas seulement du déclencheur.
        assertEquals("t f f f", platform.value("SELECT concat_ws(' ', has_table_privilege('api_app', t, 'SELECT'), "
                + "has_any_column_privilege('api_app', t, 'UPDATE'), has_table_privilege('api_app', t, 'DELETE'), "
                + "has_table_privilege('api_app', t, 'TRUNCATE')) FROM (VALUES ('alerte_qualification')) v(t)"));
        assertEquals("alerte_seq,auteur,commentaire,statut,tid", platform.value("SELECT string_agg(attname, ',' ORDER BY attname) "
                + "FROM pg_attribute WHERE attrelid = 'alerte_qualification'::regclass AND attnum > 0 "
                + "AND has_column_privilege('api_app', attrelid, attnum, 'INSERT')"));
        // Même un superutilisateur est arrêté par le déclencheur.
        assertTrue(assertThrows(SQLException.class, () -> platform.sql("DELETE FROM alerte_qualification"))
                .getMessage().contains("ajout seul"));
        assertEquals("1", rows(officer));
    }

    private static String state(Throwable error) {
        for (Throwable t = error; t != null; t = t.getCause()) {
            if (t instanceof SQLException sql) {
                return sql.getSQLState();
            }
        }
        return null;
    }

    @Provider
    @Priority(Priorities.AUTHENTICATION)
    private final class Login implements ContainerRequestFilter {
        @Override
        public void filter(ContainerRequestContext request) {
            request.setSecurityContext(new TokenSecurityContext(who, true));
        }
    }
}
