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
import tn.medimagetrust.api.data.PostgresKeyRegistry;
import tn.medimagetrust.api.images.ImageService;
import tn.medimagetrust.api.jobs.ProcessingQueue;
import tn.medimagetrust.api.keys.TenantKeyProvider;
import tn.medimagetrust.api.rest.ImageCalls;
import tn.medimagetrust.api.storage.StoredDicom;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.crypto.CryptoService;
import tn.medimagetrust.dicom.DicomImage;
import tn.medimagetrust.dicom.DicomPipelineSupport;
import tn.medimagetrust.embedding.Photometric;
import tn.medimagetrust.embedding.PipelineSupport;
import tn.medimagetrust.embedding.PixelImage;
import tn.medimagetrust.watermark.VerificationResult;
import tn.medimagetrust.watermark.WatermarkService;

import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Queue;
import java.util.UUID;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Émission et réception par l'API, entre deux établissements, sur PostgreSQL, avec de vrais fichiers chiffrés. */
@Tag("postgres")
@DisplayName("Émission et réception : de l'appel HTTP de l'émetteur au téléchargement du destinataire")
class EmissionPostgresTest {

    private static final String VALIDATE = "{\"decision\":\"valider\",\"aucunTexteIncruste\":true}";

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
        http = calls(Runnable::run, chain, Clock.systemUTC());
    }

    /** L'import garde sa propre file : seule l'émission passe par {@code pool}. */
    private static ImageCalls calls(Executor pool, AuditSink audit, Clock clock) {
        return calls(new ProcessingQueue(pool), audit, clock);
    }

    private static ImageCalls calls(ProcessingQueue queue, AuditSink audit, Clock clock) {
        ProcessingQueue direct = new ProcessingQueue(Runnable::run);
        return new ImageCalls(new ImageService(platform.api, platform.keks, platform.files(), direct, audit,
                Clock.systemUTC()), direct, audit)
                .with(new EmissionService(platform.api, platform.keks, platform.files(), queue, audit, clock),
                        new ReceptionService(platform.api, platform.keks, platform.files(), queue, audit, clock), queue);
    }

    private static JsonObject json(MockHttpResponse r) throws Exception {
        return Json.createReader(new StringReader(r.getContentAsString())).readObject();
    }

    private static String demand(String image, UUID recipient, boolean degraded) {
        return "{\"imageId\":\"" + image + "\",\"destinataireId\":\"" + recipient + "\",\"modeDegradeAccepte\":"
                + degraded + (degraded ? ",\"attestationAucunTexteVisible\":true}" : "}");
    }

    /** Image importée et validée. */
    private String markable(byte[] file) throws Exception {
        String id = json(http.as(clinician).post(file)).getString("id");
        assertEquals("marquable", json(http.decide(id, VALIDATE)).getString("etat"));
        return id;
    }

    /** Image non marquable : capacité insuffisante. */
    private String notMarkable() throws Exception {
        JsonObject image = json(http.as(clinician).post(small()));
        assertEquals("non_marquable", image.getString("etat"));
        return image.getString("id");
    }

    private static byte[] small() {
        int[] pixels = new int[64 * 64];
        for (int i = 0; i < pixels.length; i++) {
            pixels[i] = i % 4096;
        }
        return DicomPipelineSupport.fichierNomme(
                PixelImage.fromInts(64, 64, 12, Photometric.MONOCHROME2, pixels, false, false), "NOMSYNTHETIQUE", "X");
    }

    private JsonObject accepted(String body) throws Exception {
        MockHttpResponse r = http.as(clinician).emit(body);
        assertEquals(202, r.getStatus(), r.getContentAsString());
        JsonObject emission = json(r);
        assertEquals("/api/emissions/" + emission.getString("id"),
                String.valueOf(r.getOutputHeaders().getFirst("Location")));
        return json(http.get("/emissions/" + emission.getString("id")));
    }

    private void cancelled(JsonObject emission, String reason) throws Exception {
        String id = emission.getString("id");
        assertEquals("annulee", emission.getString("etat"), emission.toString());
        assertEquals(reason, emission.getString("motif"));
        assertEquals("0", platform.value("SELECT count(*) FROM emission WHERE id = ?", UUID.fromString(id)));
        assertEquals("{\"copies\":[]}", http.as(specialist).get("/reception").getContentAsString());
        assertTrue(platform.trail(clinician.tid()).stream().noneMatch(e -> e.contains(":" + id) && e.contains("SUCCESS")));
    }

    private static DicomImage read(byte[] file) {
        return StoredDicom.parse(file);
    }

    // ---------------------------------------------------------------------------------------------- copie marquée

    @Tag("SEC-F05")
    @Tag("BF03")
    @Tag("F09")
    @Test
    @DisplayName("F09, CU03, CU15 : copie marquée, re-chiffrée pour le destinataire, vérifiable par lui, jamais l'original")
    void markedCopy() throws Exception {
        byte[] file = DicomPipelineSupport.fichierNomme(PipelineSupport.normalImage(), "NOMSYNTHETIQUE", "DESCRIPTION-X");
        String image = markable(file);
        JsonObject emission = accepted(demand(image, recipient, false));
        String id = emission.getString("id");
        assertEquals("emise", emission.getString("etat"));
        assertEquals("clinique", emission.getString("flux"));
        assertEquals(recipient.toString(), emission.getString("destinataireId"));

        JsonObject received = json(http.as(specialist).get("/reception")).getJsonArray("copies").getJsonObject(0);
        assertEquals(id, received.getString("id"));
        assertEquals("Site", received.getString("emetteur"));
        assertEquals("CT", received.getString("modalite"));
        assertFalse(received.getBoolean("degradee"));
        assertEquals(received, json(http.get("/reception/" + id)));

        MockHttpResponse download = http.get("/reception/" + id + "/copie");
        assertEquals(200, download.getStatus());
        assertEquals("application/dicom", String.valueOf(download.getOutputHeaders().getFirst("Content-Type")));
        assertEquals("no-store", String.valueOf(download.getOutputHeaders().getFirst("Cache-Control")));
        assertEquals("attachment; filename=\"copie-" + id + ".dcm\"",
                String.valueOf(download.getOutputHeaders().getFirst("Content-Disposition")));
        byte[] copy = download.getOutput();
        assertEquals(platform.value("SELECT encode(copy_sha256, 'hex') FROM emission WHERE id = ?", UUID.fromString(id)),
                HexFormat.of().formatHex(StoredDicom.sha256(copy)));

        // SEC-F05 : autre fichier, autre identifiant, pixels marqués.
        assertNotEquals(read(file).sopInstanceUid(), read(copy).sopInstanceUid());
        assertNotEquals(HexFormat.of().formatHex(StoredDicom.sha256(file)),
                HexFormat.of().formatHex(StoredDicom.sha256(copy)));
        // SEC-F04 : le destinataire vérifie avec la clé publique de l'émetteur, lue au registre.
        VerificationResult verified = new WatermarkService(
                new CryptoService(new TenantKeyProvider(platform.api, specialist.tid(), platform.keks)),
                new PostgresKeyRegistry(platform.api, specialist.tid(), Clock.systemUTC()))
                .verifyCopy(read(copy).image(), Integer.parseInt(
                        platform.value("SELECT effective_bits FROM emission WHERE id = ?", UUID.fromString(id))));
        assertTrue(verified.valid());
        assertEquals(id, verified.emission().orElseThrow().emissionId().toString());

        MockHttpResponse preview = http.get("/reception/" + id + "/apercu");
        assertEquals(200, preview.getStatus());
        assertEquals("image/png", String.valueOf(preview.getOutputHeaders().getFirst("Content-Type")));

        // Trois fichiers chiffrés : original, copie de l'émetteur, copie du destinataire sous la KEK de son établissement.
        assertEquals(3, platform.storedFiles().size());
        for (Path stored : platform.storedFiles()) {
            String raw = Files.readString(stored, StandardCharsets.ISO_8859_1);
            assertFalse(raw.contains("DICM") || raw.contains("NOMSYNTHETIQUE"), "aucune copie en clair");
        }
        String kids = "SELECT e.kek_kid || '|' || r.kek_kid || '|' || (r.kek_kid = k.kid) || '|' || (e.file_id <> r.file_id) "
                + "FROM emission e JOIN reception r ON r.emission_id = e.id JOIN kek_key k ON k.tenant_id = r.tenant_id "
                + "WHERE e.id = ?";
        String[] parts = platform.value(kids, UUID.fromString(id)).split("\\|");
        assertNotEquals(parts[0], parts[1]);
        assertEquals("true", parts[2]);
        assertEquals("true", parts[3]);

        assertEquals("COPY_ISSUED EMISSION:" + id + " SUCCESS", platform.trail(clinician.tid()).getLast());
        assertEquals(List.of("COPY_ISSUED RECEPTION:" + id + " SUCCESS", "COPY_DOWNLOADED DOWNLOAD:" + id + " SUCCESS",
                "COPY_VIEWED COPY_PREVIEW:" + id + " SUCCESS"), platform.trail(specialist.tid()));
    }

    @Tag("BF11")
    @Test
    @DisplayName("SEC03 : un autre compte, même du même établissement, voit le 404 d'une copie ou d'une émission inexistante")
    void otherAccounts() throws Exception {
        String image = markable(DicomPipelineSupport.fichier(PipelineSupport.normalImage()));
        String id = accepted(demand(image, recipient, false)).getString("id");
        String unknown = http.get("/reception/" + UUID.randomUUID()).getContentAsString();
        for (MedImagePrincipal who : List.of(platform.account(specialist.tid(), Roles.SPECIALISTE),
                TestPlatform.principal(clinician.tid(), Roles.SPECIALISTE), clinician)) {
            http.as(who);
            assertEquals("{\"copies\":[]}", http.get("/reception").getContentAsString());
            for (String path : List.of("", "/apercu", "/copie")) {
                MockHttpResponse r = http.get("/reception/" + id + path);
                assertEquals(404, r.getStatus());
                assertEquals(unknown, r.getContentAsString());
            }
        }
        assertEquals(404, http.as(TestPlatform.principal(clinician.tid(), Roles.CLINICIEN)).get("/emissions/" + id)
                .getStatus(), "suivi : demandeur seulement");
        // Image ou destinataire d'un autre établissement : comme s'ils n'existaient pas.
        MedImagePrincipal other = TestPlatform.principal(platform.site(), Roles.CLINICIEN);
        assertEquals(404, http.as(other).emit(demand(image, recipient, false)).getStatus());
        assertEquals(404, http.as(clinician).emit(demand(image, UUID.randomUUID(), false)).getStatus());
    }

    @Test
    @DisplayName("Annuaire : seuls les destinataires joignables ; relation d'échange fermée → absent, puis 404")
    void directory() throws Exception {
        MedImagePrincipal far = platform.account(platform.site(), Roles.SPECIALISTE);
        UUID unreachable = platform.recipient(clinician.tid(), far, false);
        String list = http.as(clinician).get("/destinataires?flux=clinique").getContentAsString();
        assertTrue(list.contains(recipient.toString()) && !list.contains(unreachable.toString()), list);
        assertEquals("[]", http.get("/destinataires?flux=recherche").getContentAsString());
        for (String bad : List.of("", "?flux=", "?flux=CLINIQUE")) {
            assertEquals(400, http.get("/destinataires" + bad).getStatus());
        }
        String image = markable(DicomPipelineSupport.fichier(PipelineSupport.normalImage()));
        assertEquals(404, http.emit(demand(image, unreachable, false)).getStatus());
        platform.exchange(clinician.tid(), specialist.tid(), false);
        assertEquals("[]", http.get("/destinataires?flux=clinique").getContentAsString());
        assertEquals(404, http.emit(demand(image, recipient, false)).getStatus());
    }

    @Tag("SEC-M02")
    @Test
    @DisplayName("Demande mal formée : 400 ; RONI pas encore validée : 409 ; rien n'est créé")
    void badDemands() throws Exception {
        String image = json(http.as(clinician).post(DicomPipelineSupport.fichier(PipelineSupport.normalImage())))
                .getString("id");
        String good = demand(image, recipient, false);
        for (String bad : List.of("", "{}", "[]", good.replace("false", "\"false\""), good.replace("}", ",\"x\":1}"),
                good.replace(image, image.toUpperCase(java.util.Locale.ROOT) + "0"), good + good,
                good.replace(",\"modeDegradeAccepte\":false", ""))) {
            assertEquals(400, http.emit(bad).getStatus(), bad);
        }
        for (boolean accepted : new boolean[] {false, true}) {
            assertEquals(409, http.emit(demand(image, recipient, accepted)).getStatus(), "RONI à valider");
        }
        assertEquals("0", platform.value("SELECT count(*) FROM processing_job WHERE tenant_id = ?", clinician.tid()));
    }

    @Test
    @DisplayName("Réception : pages par curseur ; compte sans copie, liste vide")
    void receptionPages() throws Exception {
        platform.admin(clinician.tid(), "policy", "--degraded", "on");
        String image = notMarkable();
        List<String> expected = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
            expected.addFirst(accepted(demand(image, recipient, true)).getString("id"));
        }
        List<String> seen = new ArrayList<>();
        String next = null;
        do {
            JsonObject page = json(http.as(specialist).get("/reception?taille=1" + (next == null ? "" : "&curseur=" + next)));
            page.getJsonArray("copies").forEach(c -> seen.add(c.asJsonObject().getString("id")));
            next = page.getString("suivant", null);
        } while (next != null);
        assertEquals(expected, seen);
        for (String bad : List.of("curseur=x", "taille=0", "taille=101", "taille=-1", "curseur=")) {
            assertEquals(400, http.get("/reception?" + bad).getStatus(), bad);
        }
    }

    // ---------------------------------------------------------------------------------------------- mode dégradé

    @Tag("RM05")
    @Tag("AC09")
    @Tag("F09")
    @Test
    @DisplayName("RM05 AC09 F09 : image non marquable, aucun réglage changé : copie clinique permise avec accord, journalisée, alerte")
    void notMarkableAllowedByDefault() throws Exception {
        String image = notMarkable();
        MockHttpResponse unconfirmed = http.emit(demand(image, recipient, false));
        assertEquals(409, unconfirmed.getStatus(), "jamais sans accord explicite");
        assertEquals("about:blank", json(unconfirmed).getString("type"));

        JsonObject emission = accepted(demand(image, recipient, true));
        String id = emission.getString("id");
        assertEquals("emise_degradee", emission.getString("etat"));
        List<String> trail = platform.trail(clinician.tid());
        assertEquals(List.of("COPY_ISSUED_DEGRADED EMISSION:" + id + ":atteste SUCCESS", "ALERT_RAISED DEGRADED_EMISSION SUCCESS"),
                trail.subList(trail.size() - 2, trail.size()));
        assertTrue(json(http.as(specialist).get("/reception/" + id)).getBoolean("degradee"), "le destinataire est averti");
        assertEquals(200, http.get("/reception/" + id + "/copie").getStatus());
        assertEquals("non_marquable", json(http.as(clinician).get("/images/" + image)).getString("etat"), "statut inchangé");

        // Changer un autre réglage ne retire pas la permission.
        platform.admin(clinician.tid(), "second-person", "--active", "on");
        assertEquals("emise_degradee", accepted(demand(image, recipient, true)).getString("etat"));
    }

    @Tag("SEC-D08")
    @Test
    @DisplayName("SEC-D08 : copie non marquée seulement avec accord explicite et politique active ; alerte, et A4 à la quatrième")
    void degraded() throws Exception {
        platform.admin(clinician.tid(), "policy", "--degraded", "off");
        String image = notMarkable();
        assertEquals("about:blank", json(http.emit(demand(image, recipient, false))).getString("type"));
        MockHttpResponse forbidden = http.emit(demand(image, recipient, true));
        assertEquals(409, forbidden.getStatus());
        assertEquals("urn:medimage:problem:degraded-mode-forbidden", json(forbidden).getString("type"));
        assertEquals(1, platform.storedFiles().size());

        platform.admin(clinician.tid(), "policy", "--degraded", "on");
        assertEquals(409, http.emit(demand(image, recipient, false)).getStatus(), "jamais sans accord");
        JsonObject emission = accepted(demand(image, recipient, true));
        String id = emission.getString("id");
        assertEquals("emise_degradee", emission.getString("etat"));
        List<String> trail = platform.trail(clinician.tid());
        assertEquals(List.of("COPY_ISSUED_DEGRADED EMISSION:" + id + ":atteste SUCCESS", "ALERT_RAISED DEGRADED_EMISSION SUCCESS"),
                trail.subList(trail.size() - 2, trail.size()));

        assertTrue(json(http.as(specialist).get("/reception/" + id)).getBoolean("degradee"), "le destinataire le voit");
        byte[] copy = http.get("/reception/" + id + "/copie").getOutput();
        DicomImage original = read(small());
        DicomImage received = read(copy);
        assertNotEquals(original.sopInstanceUid(), received.sopInstanceUid());
        for (int i = 0; i < original.image().pixelCount(); i++) {
            assertEquals(original.image().pixel(i), received.image().pixel(i));
        }
        assertNotEquals(HexFormat.of().formatHex(StoredDicom.sha256(small())),
                HexFormat.of().formatHex(StoredDicom.sha256(copy)), "jamais le fichier d'origine");

        for (int i = 0; i < 3; i++) {
            assertTrue(platform.trail(clinician.tid()).stream().noneMatch(e -> e.startsWith("ALERT_RAISED A4")));
            accepted(demand(image, recipient, true));
        }
        assertEquals("ALERT_RAISED A4:" + clinician.sub() + " SUCCESS", platform.trail(clinician.tid()).getLast());
    }

    @Tag("SEC07")
    @Tag("SEC-D08")
    @Tag("RM05")
    @Tag("F09")
    @Test
    @DisplayName("RM05 F09 A4 : trois copies non marquées, redémarrage d'api, la quatrième en 24 h lève l'alerte ; la suivante la compte")
    void degradedAlertSurvivesRestart() throws Exception {
        platform.admin(clinician.tid(), "policy", "--degraded", "on");
        String image = notMarkable();
        for (int i = 0; i < 3; i++) {
            accepted(demand(image, recipient, true));
        }
        assertTrue(platform.trail(clinician.tid()).stream().noneMatch(e -> e.startsWith("ALERT_RAISED A4")), "trois : rien");
        try (TestPlatform.Instance fresh = platform.restarted()) {
            http = calls(Runnable::run, platform.chain(fresh.sessions()), Clock.systemUTC()).as(clinician);
            accepted(demand(image, recipient, true));
            assertEquals("ALERT_RAISED A4:" + clinician.sub() + " SUCCESS", platform.trail(clinician.tid()).getLast());
            accepted(demand(image, recipient, true));
        }
        assertEquals(1, platform.trail(clinician.tid()).stream().filter(e -> e.startsWith("ALERT_RAISED A4")).count());
        assertEquals("5", platform.value("SELECT occurrences FROM security_alert WHERE tenant_id = ? AND rule = 'A4'",
                clinician.tid()));
    }

    @Test
    @DisplayName("Accord pour une copie non marquée sur une image marquable : la copie est marquée quand même")
    void acceptanceNeverDowngrades() throws Exception {
        String image = markable(DicomPipelineSupport.fichier(PipelineSupport.normalImage()));
        assertEquals("emise", accepted(demand(image, recipient, true)).getString("etat"));
    }

    private static String demand(String image, UUID recipient, boolean degraded, String reason) {
        return demand(image, recipient, degraded).replace("}", ",\"motifNonMarquee\":\"" + reason + "\"}");
    }

    private void refused(String body, String type) throws Exception {
        MockHttpResponse r = http.as(clinician).emit(body);
        assertEquals(409, r.getStatus());
        assertEquals(type, json(r).getString("type"));
        assertEquals("0", platform.value("SELECT count(*) FROM processing_job WHERE tenant_id = ?", clinician.tid()));
    }

    @Test
    @DisplayName("RM05 AC09 : texte incrusté, réglage par défaut : copie non marquée refusée, même avec motif et mode dégradé permis")
    void burnedInRefusedByDefault() throws Exception {
        String forbidden = "urn:medimage:problem:burned-in-forbidden";
        String declared = json(http.as(clinician).post(DicomPipelineSupport.annotationIncrustee(PipelineSupport.normalImage())))
                .getString("id");
        String seen = json(http.post(DicomPipelineSupport.fichier(PipelineSupport.normalImage()))).getString("id");
        assertEquals("non_marquable", json(http.decide(seen, "{\"decision\":\"refuser\",\"motif\":\"texte_incruste\"}"))
                .getString("etat"));
        for (String image : List.of(declared, seen)) {
            refused(demand(image, recipient, true), forbidden);
            refused(demand(image, recipient, true, "urgence"), forbidden);
            refused(demand(image, recipient, false, "urgence"), "about:blank");
        }
        // L'autorisation propre au texte incrusté ne remplace pas celle du mode dégradé.
        platform.admin(clinician.tid(), "policy", "--degraded", "off");
        platform.admin(clinician.tid(), "burned-in", "--active", "on");
        refused(demand(declared, recipient, true, "urgence"), "urn:medimage:problem:degraded-mode-forbidden");
        assertEquals(2, platform.storedFiles().size());
        assertTrue(platform.trail(specialist.tid()).isEmpty());
    }

    @Test
    @DisplayName("Texte incrusté, politique favorable : motif de la liste exigé, gardé au registre et à l'audit, alerte A4")
    void burnedInAnnotation() throws Exception {
        platform.admin(clinician.tid(), "policy", "--degraded", "on");
        platform.admin(clinician.tid(), "burned-in", "--active", "on");
        String image = json(http.as(clinician).post(DicomPipelineSupport.annotationIncrustee(PipelineSupport.normalImage())))
                .getString("id");
        refused(demand(image, recipient, true), "urn:medimage:problem:unmarked-reason-required");
        for (String bad : List.of("", "URGENCE", "autre", "x\\n")) {
            assertEquals(400, http.emit(demand(image, recipient, true, bad)).getStatus(), bad);
        }
        JsonObject emission = accepted(demand(image, recipient, true, "urgence"));
        String id = emission.getString("id");
        assertEquals("emise_degradee", emission.getString("etat"));
        assertEquals("urgence", platform.value("SELECT unmarked_reason FROM emission WHERE id = ?", UUID.fromString(id)));
        List<String> trail = platform.trail(clinician.tid());
        assertEquals(List.of("COPY_ISSUED_DEGRADED EMISSION:" + id + ":urgence SUCCESS",
                "ALERT_RAISED DEGRADED_EMISSION SUCCESS", "ALERT_RAISED A4 SUCCESS"),
                trail.subList(trail.size() - 3, trail.size()));
        assertEquals(409, http.as(specialist).get("/reception/" + id + "/apercu").getStatus());
        assertTrue(platform.trail(specialist.tid()).stream().noneMatch(e -> e.startsWith("COPY_VIEWED")));
    }

    @Test
    @DisplayName("Motif donné sans texte incrusté : sans effet, jamais gardé au registre")
    void uselessReason() throws Exception {
        platform.admin(clinician.tid(), "policy", "--degraded", "on");
        String id = accepted(demand(notMarkable(), recipient, true, "urgence")).getString("id");
        assertEquals("aucun", platform.value("SELECT coalesce(unmarked_reason, 'aucun') FROM emission WHERE id = ?",
                UUID.fromString(id)));
    }

    @Test
    @DisplayName("Texte incrusté : autorisation retirée pendant l'attente → annulée, rien n'est déposé")
    void burnedInWithdrawnWhileWaiting() throws Exception {
        platform.admin(clinician.tid(), "policy", "--degraded", "on");
        platform.admin(clinician.tid(), "burned-in", "--active", "on");
        String image = json(http.as(clinician).post(DicomPipelineSupport.annotationIncrustee(PipelineSupport.normalImage())))
                .getString("id");
        Queue<Runnable> waiting = new ArrayDeque<>();
        http = calls(waiting::add, chain, Clock.systemUTC());
        String id = accepted(demand(image, recipient, true, "urgence")).getString("id");
        platform.admin(clinician.tid(), "burned-in", "--active", "off");
        waiting.remove().run();
        cancelled(json(http.get("/emissions/" + id)), "texte_incruste_interdit");
        assertEquals(1, platform.storedFiles().size());
    }

    @Test
    @DisplayName("Politique du destinataire « pas de copie non marquée » : dépôt refusé, audité dans les deux chaînes")
    void refusedByRecipient() throws Exception {
        platform.admin(clinician.tid(), "policy", "--degraded", "on");
        platform.admin(specialist.tid(), "unmarked-copies", "--accept", "off");
        String image = notMarkable();
        JsonObject emission = accepted(demand(image, recipient, true));
        String id = emission.getString("id");
        cancelled(emission, "refusee_par_destinataire");
        assertEquals("COPY_REFUSED EMISSION:" + id + " DENIED", platform.trail(clinician.tid()).getLast());
        assertEquals(List.of("ALERT_RAISED A5 SUCCESS", "COPY_REFUSED RECEPTION:" + id + " DENIED"),
                platform.trail(specialist.tid()), "changement de politique (A5), puis refus");
        assertEquals(1, platform.storedFiles().size(), "les deux fichiers de la copie sont supprimés");

        // Une copie marquée passe toujours ; une copie non marquée passe de nouveau si la politique change.
        assertEquals("emise", accepted(demand(markable(DicomPipelineSupport.fichier(PipelineSupport.normalImage())),
                recipient, false)).getString("etat"));
        platform.admin(specialist.tid(), "unmarked-copies", "--accept", "on");
        assertEquals("emise_degradee", accepted(demand(image, recipient, true)).getString("etat"));
    }

    @Test
    @DisplayName("Relation fermée après l'envoi : copie toujours lisible, fermeture auditée chez les deux établissements")
    void receivedCopyStaysReadable() throws Exception {
        String image = markable(DicomPipelineSupport.fichier(PipelineSupport.normalImage()));
        String id = accepted(demand(image, recipient, false)).getString("id");
        platform.exchange(clinician.tid(), specialist.tid(), false);
        http.as(specialist);
        assertEquals(id, json(http.get("/reception")).getJsonArray("copies").getJsonObject(0).getString("id"));
        assertEquals(200, http.get("/reception/" + id + "/apercu").getStatus());
        assertEquals(200, http.get("/reception/" + id + "/copie").getStatus());
        assertEquals("EXCHANGE_CLOSED to:" + specialist.tid() + ":clinique SUCCESS",
                platform.trail(clinician.tid()).getLast());
        assertTrue(platform.trail(specialist.tid())
                .contains("EXCHANGE_CLOSED from:" + clinician.tid() + ":clinique SUCCESS"));
        assertEquals(404, http.as(clinician).emit(demand(image, recipient, false)).getStatus(), "plus aucun envoi");
    }

    // ---------------------------------------------------------------------------------------------- échecs fermés

    @Test
    @DisplayName("Service non configuré, chez l'émetteur ou chez le destinataire : 503, audit et alerte, rien n'est créé")
    void notConfigured() throws Exception {
        UUID bare = platform.bareSite();
        platform.admin(bare, "issuer", "--label", "Sans clé");
        MedImagePrincipal far = platform.account(bare, Roles.SPECIALISTE);
        UUID noKey = platform.recipient(clinician.tid(), far, true);
        String image = markable(DicomPipelineSupport.fichier(PipelineSupport.normalImage()));
        MockHttpResponse r = http.emit(demand(image, noKey, false));
        assertEquals(503, r.getStatus());
        assertEquals("urn:medimage:problem:service-not-configured", json(r).getString("type"));
        List<String> trail = platform.trail(clinician.tid());
        assertEquals(List.of("SERVICE_NOT_CONFIGURED SERVICE_NOT_CONFIGURED:kek_destinataire FAILURE",
                "ALERT_RAISED SERVICE_NOT_CONFIGURED SUCCESS"), trail.subList(trail.size() - 2, trail.size()));
        assertEquals("0", platform.value("SELECT count(*) FROM processing_job WHERE tenant_id = ?", clinician.tid()));
        assertEquals(1, platform.storedFiles().size());
    }

    @Test
    @DisplayName("File pleine : 503 avec Retry-After, demande close, rien n'est émis")
    void fullQueue() throws Exception {
        String image = markable(DicomPipelineSupport.fichier(PipelineSupport.normalImage()));
        MockHttpResponse r = calls(task -> {
            throw new RejectedExecutionException();
        }, chain, Clock.systemUTC()).as(clinician).emit(demand(image, recipient, false));
        assertEquals(503, r.getStatus());
        assertEquals("15", String.valueOf(r.getOutputHeaders().getFirst("Retry-After")));
        assertEquals("echec|file_pleine", platform.value("SELECT state || '|' || reason FROM processing_job "
                + "WHERE tenant_id = ?", clinician.tid()));
    }

    @Test
    @DisplayName("Délai dépassé : « annulée », et la tâche lancée ensuite n'émet rien")
    void deadline() throws Exception {
        String image = markable(DicomPipelineSupport.fichier(PipelineSupport.normalImage()));
        Queue<Runnable> waiting = new ArrayDeque<>();
        MovingClock clock = new MovingClock();
        http = calls(waiting::add, chain, clock);
        JsonObject emission = accepted(demand(image, recipient, false));
        assertEquals("en_cours", emission.getString("etat"));
        clock.now = clock.now.plus(EmissionService.TIME_LIMIT).plusSeconds(1);
        String path = "/emissions/" + emission.getString("id");
        cancelled(json(http.get(path)), "delai_depasse");
        waiting.remove().run();
        cancelled(json(http.as(clinician).get(path)), "delai_depasse");
        assertEquals(1, platform.storedFiles().size());
    }

    @Test
    @DisplayName("Délai dépassé pendant le calcul : la base refuse l'enregistrement, les deux fichiers sont supprimés")
    void deadlineDuringWork() throws Exception {
        String image = markable(DicomPipelineSupport.fichier(PipelineSupport.normalImage()));
        MovingClock clock = new MovingClock();
        // Lectures : demande, début du travail, date de la copie, puis fin du travail, trop tard.
        clock.lateAfter = 3;
        http = calls(Runnable::run, chain, clock);
        cancelled(accepted(demand(image, recipient, false)), "delai_depasse");
        assertEquals(1, platform.storedFiles().size());
        assertTrue(platform.trail(specialist.tid()).isEmpty());
    }

    @Tag("SEC08")
    @Test
    @DisplayName("SEC08 : calcul de plus de 30 s arrêté, quelle que soit l'étape : émission annulée, aucun fichier gardé, rien en réception")
    void computationTooLong() throws Exception {
        String image = markable(DicomPipelineSupport.fichier(PipelineSupport.normalImage()));
        // Quatre étapes d'une copie marquée : original lu, marquage, relecture, avant l'enregistrement.
        for (int step = 1; step <= 4; step++) {
            java.util.concurrent.atomic.AtomicInteger left = new java.util.concurrent.atomic.AtomicInteger(step);
            http = calls(new ProcessingQueue(Runnable::run,
                    () -> left.getAndDecrement() > 0 ? 0 : Duration.ofSeconds(31).toNanos()), chain, Clock.systemUTC());
            cancelled(accepted(demand(image, recipient, false)), "delai_depasse");
            assertEquals(1, platform.storedFiles().size(), "étape " + step);
            assertTrue(platform.trail(clinician.tid()).getLast().endsWith(" FAILURE"));
        }
        assertEquals("0", platform.value("SELECT count(*) FROM emission WHERE tenant_id = ?", clinician.tid()));
        assertTrue(platform.trail(specialist.tid()).isEmpty());
    }

    @Test
    @DisplayName("Relation d'échange fermée pendant l'attente : annulée, aucun fichier gardé, rien chez le destinataire")
    void exchangeClosedWhileWaiting() throws Exception {
        String image = markable(DicomPipelineSupport.fichier(PipelineSupport.normalImage()));
        Queue<Runnable> waiting = new ArrayDeque<>();
        http = calls(waiting::add, chain, Clock.systemUTC());
        String id = accepted(demand(image, recipient, false)).getString("id");
        platform.exchange(clinician.tid(), specialist.tid(), false);
        waiting.remove().run();
        cancelled(json(http.get("/emissions/" + id)), "depot_refuse");
        assertEquals("COPY_ISSUED EMISSION:" + id + " FAILURE", platform.trail(clinician.tid()).getLast());
        assertEquals(1, platform.storedFiles().size());
        assertEquals(List.of("EXCHANGE_CLOSED from:" + clinician.tid() + ":clinique SUCCESS"),
                platform.trail(specialist.tid()), "la fermeture, et rien sur la copie");
    }

    @Tag("SEC05")
    @Test
    @DisplayName("SEC05 : original altéré → émission annulée, alerte A6")
    void alteredOriginal() throws Exception {
        String image = markable(DicomPipelineSupport.fichier(PipelineSupport.normalImage()));
        flip(platform.storedFiles().getFirst());
        cancelled(accepted(demand(image, recipient, false)), "original_altere");
        assertTrue(platform.trail(clinician.tid()).containsAll(List.of(
                "ORIGINAL_HASH_MISMATCH INTEGRITY_FAILURE:" + image + " FAILURE", "ALERT_RAISED A6 SUCCESS")));
    }

    @Test
    @DisplayName("Copie du destinataire altérée : ni aperçu ni téléchargement, alerte A6 chez lui, l'émetteur garde la sienne")
    void alteredCopy() throws Exception {
        String image = markable(DicomPipelineSupport.fichier(PipelineSupport.normalImage()));
        String id = accepted(demand(image, recipient, false)).getString("id");
        String file = platform.value("SELECT file_id FROM reception WHERE emission_id = ?", UUID.fromString(id));
        flip(platform.storedFiles().stream().filter(p -> p.toString().contains(file)).findFirst().orElseThrow());
        http.as(specialist);
        assertEquals(500, http.get("/reception/" + id + "/copie").getStatus());
        assertEquals(500, http.get("/reception/" + id + "/apercu").getStatus());
        List<String> trail = platform.trail(specialist.tid());
        assertTrue(trail.contains("ALERT_RAISED A6 SUCCESS"), trail.toString());
        assertTrue(trail.stream().noneMatch(e -> e.startsWith("COPY_DOWNLOADED") || e.startsWith("COPY_VIEWED")));
    }

    @Test
    @DisplayName("Journal indisponible : aperçu et téléchargement refusés (503), aucun octet envoyé")
    void auditUnavailable() throws Exception {
        String image = markable(DicomPipelineSupport.fichier(PipelineSupport.normalImage()));
        String id = accepted(demand(image, recipient, false)).getString("id");
        ImageCalls broken = calls(Runnable::run, e -> {
            throw new IllegalStateException("journal arrêté");
        }, Clock.systemUTC()).as(specialist);
        for (String path : List.of("/apercu", "/copie")) {
            MockHttpResponse r = broken.get("/reception/" + id + path);
            assertEquals(503, r.getStatus());
            assertFalse(r.getContentAsString().contains("DICM"));
        }
    }

    @Test
    @DisplayName("SEC-D05 : 64 destinataires au plus par image ; un destinataire déjà servi reste possible")
    void recipientLimit() throws Exception {
        String image = markable(DicomPipelineSupport.fichier(PipelineSupport.normalImage()));
        String first = accepted(demand(image, recipient, false)).getString("id");
        // 63 autres copies, écrites directement : le calcul de 63 marquages n'apporte rien ici.
        platform.sql("""
                WITH accounts AS (
                  INSERT INTO account (id, tenant_id, login, password_phc, roles, etab)
                  SELECT n.id, a.tenant_id, 'n' || substr(n.id::text, 1, 12), a.password_phc, a.roles, a.etab
                  FROM (SELECT gen_random_uuid() AS id FROM generate_series(1, 63)) n, account a
                  WHERE a.id = (SELECT recipient_subject FROM recipient WHERE id = ?) RETURNING id),
                more AS (
                  INSERT INTO recipient (id, tenant_id, label, institution, flow, recipient_tenant_id, recipient_subject)
                  SELECT gen_random_uuid(), r.tenant_id, r.label, r.institution, r.flow, r.recipient_tenant_id, accounts.id
                  FROM recipient r, accounts WHERE r.id = ? RETURNING id)
                INSERT INTO emission (id, tenant_id, image_id, recipient_id, flow, degraded, requested_by, file_id,
                    kek_kid, copy_sha256, copy_uid_sha256, signing_kid, proof_sha256, f_commit, token_version,
                    profile_version, effective_bits, qim_delta, bits_stored, pixel_representation, signed_output)
                SELECT gen_random_uuid(), e.tenant_id, e.image_id, more.id, e.flow, e.degraded, e.requested_by,
                    gen_random_uuid(), e.kek_kid, sha256(more.id::text::bytea), sha256(('u' || more.id)::bytea),
                    e.signing_kid, sha256(('w' || more.id)::bytea), e.f_commit, e.token_version,
                    e.profile_version, e.effective_bits, e.qim_delta, e.bits_stored, e.pixel_representation,
                    e.signed_output
                FROM emission e, more WHERE e.id = ?""", recipient, recipient, UUID.fromString(first));
        MedImagePrincipal extra = platform.account(specialist.tid(), Roles.SPECIALISTE);
        UUID sixtyFifth = platform.recipient(clinician.tid(), extra, true);
        MockHttpResponse r = http.as(clinician).emit(demand(image, sixtyFifth, false));
        assertEquals(409, r.getStatus());
        assertEquals("urn:medimage:problem:recipient-limit", json(r).getString("type"));
        assertEquals("emise", accepted(demand(image, recipient, false)).getString("etat"));
    }

    private static void flip(Path file) throws Exception {
        byte[] bytes = Files.readAllBytes(file);
        bytes[bytes.length / 2] ^= 1;
        Files.write(file, bytes);
    }

    /** Horloge avancée par le test ; {@code lateAfter} : trop tard après ce nombre de lectures. */
    private static final class MovingClock extends Clock {
        private Instant now = Instant.now();
        private int lateAfter = Integer.MAX_VALUE;

        @Override
        public Instant instant() {
            return lateAfter-- > 0 ? now : now.plus(Duration.ofHours(1));
        }

        @Override
        public java.time.ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }
    }
}
