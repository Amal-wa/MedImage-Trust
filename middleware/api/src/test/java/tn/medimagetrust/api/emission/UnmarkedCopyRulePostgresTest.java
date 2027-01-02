package tn.medimagetrust.api.emission;

import jakarta.json.Json;
import jakarta.json.JsonObject;
import org.jboss.resteasy.mock.MockHttpResponse;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.medimagetrust.api.TestPlatform;
import tn.medimagetrust.api.data.EmissionRepository_;
import tn.medimagetrust.api.data.EmissionRow;
import tn.medimagetrust.api.images.ImageService;
import tn.medimagetrust.api.jobs.ProcessingQueue;
import tn.medimagetrust.api.rest.ImageCalls;
import tn.medimagetrust.api.storage.StoredDicom;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.dicom.DicomPipelineSupport;
import tn.medimagetrust.embedding.Photometric;
import tn.medimagetrust.embedding.PixelImage;

import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.sql.SQLException;
import java.time.Clock;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.List;
import java.util.Queue;
import java.util.UUID;
import java.util.concurrent.Executor;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Copie non marquée : chaque cause, avec et sans réglage, motif et attestation, par l'API puis directement en base. */
@Tag("postgres")
@Tag("RM05")
@Tag("AC09")
@Tag("F09")
@DisplayName("RM05 AC09 F09 : règle d'une copie non marquée, par cause")
class UnmarkedCopyRulePostgresTest {

    private static final String PROBLEM = "urn:medimage:problem:";
    private static final List<String> ALLOWED = List.of("capacite_insuffisante", "marquage_impossible");
    private static final List<String> WITH_SETTING = List.of("annotation_incrustee", "overlay_present", "roi_insuffisante",
            "roni_refusee");
    private static final List<String> FORBIDDEN = List.of("controle_copie_echec", "profil_non_pris_en_charge");

    private static TestPlatform platform;

    @TempDir
    Path dir;
    private MedImagePrincipal clinician;
    private MedImagePrincipal specialist;
    private UUID recipient;
    private AuditSink chain;
    private ImageCalls http;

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
        clinician = TestPlatform.principal(platform.site(), Roles.CLINICIEN);
        specialist = platform.account(platform.site(), Roles.SPECIALISTE);
        recipient = platform.recipient(clinician.tid(), specialist, true);
        chain = platform.chain();
        http = calls(Runnable::run);
    }

    private ImageCalls calls(Executor pool) {
        ProcessingQueue direct = new ProcessingQueue(Runnable::run);
        ProcessingQueue queue = new ProcessingQueue(pool);
        Clock clock = Clock.systemUTC();
        return new ImageCalls(new ImageService(platform.api, platform.keks, platform.files(), direct, chain, clock), direct, chain)
                .with(new EmissionService(platform.api, platform.keks, platform.files(), queue, chain, clock),
                        new ReceptionService(platform.api, platform.keks, platform.files(), queue, chain, clock), queue)
                .as(clinician);
    }

    private static JsonObject json(MockHttpResponse r) throws Exception {
        return Json.createReader(new StringReader(r.getContentAsString())).readObject();
    }

    private static List<String> causes() {
        List<String> all = new ArrayList<>(ALLOWED);
        all.addAll(WITH_SETTING);
        all.addAll(FORBIDDEN);
        return all;
    }

    /** Image non marquable, dont la cause est ensuite posée directement. */
    private UUID image(String cause) throws Exception {
        PixelImage small = PixelImage.fromInts(64, 64, 12, Photometric.MONOCHROME2, new int[64 * 64], false, false);
        JsonObject imported = json(http.post(DicomPipelineSupport.fichier(small)));
        assertEquals("non_marquable", imported.getString("etat"));
        UUID id = UUID.fromString(imported.getString("id"));
        platform.sql("UPDATE image SET not_markable_reason = ? WHERE id = ?", cause, id);
        return id;
    }

    private MockHttpResponse demand(UUID image, String reason, boolean attested) {
        return http.emit("{\"imageId\":\"" + image + "\",\"destinataireId\":\"" + recipient + "\",\"modeDegradeAccepte\":true"
                + (reason == null ? "" : ",\"motifNonMarquee\":\"" + reason + "\"")
                + (attested ? ",\"attestationAucunTexteVisible\":true" : "") + "}");
    }

    private void setting(boolean allowed) throws Exception {
        platform.admin(clinician.tid(), "burned-in", "--active", allowed ? "on" : "off");
    }

    // ---------------------------------------------------------------------------------------------- les deux règles

    @Test
    @DisplayName("RM05 : Java et la base donnent la même règle pour chaque cause de la liste, et pour une cause absente ou inconnue")
    void sameRuleInJavaAndDatabase() throws Exception {
        List<String> listed = new ArrayList<>();
        Matcher m = Pattern.compile("'([a-z_]+)'").matcher(platform.value(
                "SELECT pg_get_constraintdef(oid) FROM pg_constraint WHERE conname = 'image_not_markable_reason_check'"));
        while (m.find()) {
            listed.add(m.group(1));
        }
        assertEquals(causes().stream().sorted().toList(), listed.stream().sorted().toList(), "toute nouvelle cause exige une règle ici");
        List<String> all = new ArrayList<>(listed);
        all.addAll(List.of("", "inconnue", "CAPACITE_INSUFFISANTE", "capacite_insuffisante "));
        all.add(null);
        for (String cause : all) {
            UnmarkedCopyRule expected = ALLOWED.contains(String.valueOf(cause)) ? UnmarkedCopyRule.ALLOWED
                    : WITH_SETTING.contains(String.valueOf(cause)) ? UnmarkedCopyRule.WITH_SETTING : UnmarkedCopyRule.FORBIDDEN;
            assertEquals(expected, UnmarkedCopyRule.of(cause), cause);
            assertEquals(expected.code(), platform.value("SELECT unmarked_copy_rule(?)", cause), cause);
        }
    }

    // ---------------------------------------------------------------------------------------------- par l'API

    private static String expected(String cause, boolean setting, String reason, boolean attested) {
        if (ALLOWED.contains(cause)) {
            return attested ? "emise_degradee" : PROBLEM + "attestation-required";
        }
        if (FORBIDDEN.contains(cause)) {
            return PROBLEM + "unmarked-copy-forbidden";
        }
        return !setting ? PROBLEM + "burned-in-forbidden" : reason == null ? PROBLEM + "unmarked-reason-required" : "emise_degradee";
    }

    @Test
    @DisplayName("RM05 AC09 F09 : API : 8 causes × réglage par défaut ou permis × motif × attestation")
    void everyCauseThroughTheApi() throws Exception {
        for (boolean setting : new boolean[] {false, true}) {
            if (setting) {
                setting(true);
            }
            for (String cause : causes()) {
                UUID image = image(cause);
                for (String reason : new String[] {null, "urgence"}) {
                    for (boolean attested : new boolean[] {false, true}) {
                        String label = cause + ", réglage " + setting + ", motif " + reason + ", attestation " + attested;
                        MockHttpResponse r = demand(image, reason, attested);
                        String expected = expected(cause, setting, reason, attested);
                        if (!expected.equals("emise_degradee")) {
                            assertEquals(409, r.getStatus(), label);
                            assertEquals(expected, json(r).getString("type"), label);
                            continue;
                        }
                        assertEquals(202, r.getStatus(), label);
                        String id = json(r).getString("id");
                        assertEquals(expected, json(http.get("/emissions/" + id)).getString("etat"), label);
                        boolean kept = ALLOWED.contains(cause);
                        assertEquals(kept ? "|true" : "urgence|false", platform.value("SELECT coalesce(unmarked_reason, '') || '|' "
                                + "|| burned_text_attested FROM emission WHERE id = ?", UUID.fromString(id)), label);
                        // L'attestation, ou le motif, est au journal avec son auteur.
                        assertEquals(clinician.sub() + "|EMISSION:" + id + (kept ? ":atteste" : ":urgence") + "|SUCCESS",
                                platform.value("SELECT actor || '|' || resource || '|' || result FROM audit_log "
                                        + "WHERE tenant_id = ? AND type = 'COPY_ISSUED_DEGRADED' ORDER BY seq DESC LIMIT 1", clinician.tid()), label);
                    }
                }
            }
        }
        assertEquals("non_marquable", platform.value("SELECT DISTINCT state FROM image WHERE tenant_id = ?", clinician.tid()),
                "aucune demande ne change le statut");
    }

    @Test
    @DisplayName("RM05 : attestation mal formée : 400 ; seule la valeur « true » en est une")
    void malformedAttestation() throws Exception {
        UUID image = image("capacite_insuffisante");
        for (String bad : List.of("false", "\"true\"", "1", "null")) {
            assertEquals(400, http.emit("{\"imageId\":\"" + image + "\",\"destinataireId\":\"" + recipient
                    + "\",\"modeDegradeAccepte\":true,\"attestationAucunTexteVisible\":" + bad + "}").getStatus(), bad);
        }
    }

    @Test
    @DisplayName("RM05 : règle relue au moment du dépôt : cause changée pendant l'attente, émission annulée et rien de déposé")
    void checkedAgainAtDeposit() throws Exception {
        Queue<Runnable> waiting = new ArrayDeque<>();
        http = calls(waiting::add);
        record Change(String cause, String reason) {
        }
        for (Change c : List.of(new Change("controle_copie_echec", "image_non_marquable"),
                new Change("overlay_present", "texte_incruste_interdit"))) {
            UUID image = image("marquage_impossible");
            String id = json(demand(image, null, true)).getString("id");
            platform.sql("UPDATE image SET not_markable_reason = ? WHERE id = ?", c.cause(), image);
            waiting.remove().run();
            JsonObject after = json(http.get("/emissions/" + id));
            assertEquals("annulee|" + c.reason(), after.getString("etat") + "|" + after.getString("motif"));
        }
        setting(true);
        UUID image = image("overlay_present");
        String id = json(demand(image, "urgence", false)).getString("id");
        platform.sql("UPDATE image SET not_markable_reason = 'capacite_insuffisante' WHERE id = ?", image);
        waiting.remove().run();
        assertEquals("attestation_absente", json(http.get("/emissions/" + id)).getString("motif"));
        assertEquals("0", platform.value("SELECT count(*) FROM emission WHERE tenant_id = ?", clinician.tid()));
        assertEquals("0", platform.value("SELECT count(*) FROM reception WHERE tenant_id = ?", specialist.tid()));
    }

    // ---------------------------------------------------------------------------------------------- directement en base

    private static final class RolledBack extends RuntimeException {
        private static final long serialVersionUID = 1L;
    }

    private static byte[] hash() {
        return StoredDicom.sha256(UUID.randomUUID().toString().getBytes(StandardCharsets.UTF_8));
    }

    /** Insère la copie avec le compte de l'application, sans passer par les règles de Java, puis annule : « acceptée » ou le refus. */
    private String insert(UUID image, String reason, boolean attested, int kid) {
        EmissionRow row = new EmissionRow();
        row.id = UUID.randomUUID();
        row.imageId = image;
        row.recipientId = recipient;
        row.flow = "clinique";
        row.degraded = true;
        row.unmarkedReason = reason;
        row.burnedTextAttested = attested;
        row.requestedBy = UUID.fromString(clinician.sub());
        row.fileId = UUID.randomUUID();
        row.kekKid = kid;
        row.copySha256 = hash();
        row.copyUidSha256 = hash();
        try {
            platform.api.inTransaction(clinician.tid(), s -> {
                new EmissionRepository_(s).insert(row);
                throw new RolledBack();
            });
        } catch (RolledBack e) {
            return "acceptée";
        } catch (RuntimeException e) {
            for (Throwable t = e; t != null; t = t.getCause()) {
                if (t instanceof SQLException sql) {
                    return sql.getSQLState();
                }
            }
            throw e;
        }
        throw new AssertionError();
    }

    @Test
    @DisplayName("RM05 AC09 F09 : base seule : 8 causes × réglage × motif × attestation ; et image marquable, jamais sans marque")
    void everyCauseInTheDatabase() throws Exception {
        int kid = Integer.parseInt(platform.value("SELECT kid FROM kek_key WHERE tenant_id = ?", clinician.tid()));
        for (boolean setting : new boolean[] {false, true}) {
            if (setting) {
                setting(true);
            }
            for (String cause : causes()) {
                UUID image = image(cause);
                for (String reason : new String[] {null, "urgence"}) {
                    for (boolean attested : new boolean[] {false, true}) {
                        // Une ligne porte soit l'attestation, soit le motif : les deux ensemble ne correspondent à aucune règle.
                        boolean accepted = ALLOWED.contains(cause) ? attested && reason == null
                                : WITH_SETTING.contains(cause) && setting && reason != null && !attested;
                        assertEquals(accepted ? "acceptée" : "23514", insert(image, reason, attested, kid),
                                cause + ", réglage " + setting + ", motif " + reason + ", attestation " + attested);
                    }
                }
            }
        }
        platform.admin(clinician.tid(), "policy", "--degraded", "off");
        assertEquals("23514", insert(image("capacite_insuffisante"), null, true, kid), "mode dégradé interdit");
        platform.admin(clinician.tid(), "policy", "--degraded", "on");

        JsonObject proposed = json(http.post(DicomPipelineSupport.fichier(tn.medimagetrust.embedding.PipelineSupport.normalImage())));
        assertEquals("roni_proposee", proposed.getString("etat"));
        UUID image = UUID.fromString(proposed.getString("id"));
        assertEquals("23514", insert(image, null, true, kid), "zone pas encore validée");
        assertEquals(200, http.decide(image.toString(), "{\"decision\":\"valider\",\"aucunTexteIncruste\":true}").getStatus());
        assertEquals("23514", insert(image, null, true, kid), "image marquable");
        assertTrue(platform.trail(specialist.tid()).isEmpty());
    }
}
