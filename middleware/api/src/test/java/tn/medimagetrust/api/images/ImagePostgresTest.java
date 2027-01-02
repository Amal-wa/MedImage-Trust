package tn.medimagetrust.api.images;

import jakarta.json.Json;
import jakarta.json.JsonArray;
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
import tn.medimagetrust.api.jobs.ProcessingQueue;
import tn.medimagetrust.api.rest.ImageCalls;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.dicom.DicomPipelineSupport;
import tn.medimagetrust.embedding.Photometric;
import tn.medimagetrust.embedding.PipelineSupport;
import tn.medimagetrust.embedding.PixelImage;

import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Import et RONI par l'API, sur PostgreSQL, avec le vrai magasin de KEK et de vrais fichiers chiffrés. */
@Tag("postgres")
@DisplayName("Images : import, aperçu, masque et décision RONI, de l'appel HTTP à la base")
class ImagePostgresTest {

    private static final String VALIDATE = "{\"decision\":\"valider\",\"aucunTexteIncruste\":true}";

    private static TestPlatform platform;

    @TempDir
    Path dir;
    private MedImagePrincipal clinician;
    private MedImagePrincipal specialist;
    private MedImagePrincipal stranger;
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
        UUID a = platform.site();
        clinician = TestPlatform.principal(a, Roles.CLINICIEN);
        specialist = TestPlatform.principal(a, Roles.SPECIALISTE);
        stranger = TestPlatform.principal(platform.site(), Roles.CLINICIEN);
        http = calls(platform.chain());
    }

    private static ImageCalls calls(AuditSink audit) {
        return calls(audit, new ProcessingQueue(Runnable::run));
    }

    private static ImageCalls calls(AuditSink audit, ProcessingQueue queue) {
        return new ImageCalls(new ImageService(platform.api, platform.keks, platform.files(), queue, audit,
                Clock.systemUTC()), queue, audit);
    }

    private static JsonObject json(MockHttpResponse r) throws Exception {
        return Json.createReader(new StringReader(r.getContentAsString())).readObject();
    }

    private JsonObject imported(byte[] file) throws Exception {
        MockHttpResponse r = http.as(clinician).post(file);
        assertEquals(201, r.getStatus(), r.getContentAsString());
        assertEquals("no-store", String.valueOf(r.getOutputHeaders().getFirst("Cache-Control")));
        JsonObject image = json(r);
        assertEquals("/api/images/" + image.getString("id"),
                String.valueOf(r.getOutputHeaders().getFirst("Location")));
        return image;
    }

    private static PixelImage small() {
        return PixelImage.fromInts(64, 64, 12, Photometric.MONOCHROME2, new int[64 * 64], false, false);
    }

    @Tag("SEC-M02")
    @Tag("SEC-P01")
    @Tag("BF02")
    @Test
    @DisplayName("CU02, CU16 : import, liste, aperçu, masque, validation par le spécialiste, journal, fichier chiffré")
    void importThenValidate() throws Exception {
        PixelImage pixels = PipelineSupport.normalImage();
        byte[] file = DicomPipelineSupport.fichierNomme(pixels, "NOMSYNTHETIQUE", "DESCRIPTION-X");
        JsonObject image = imported(file);
        String id = image.getString("id");
        assertEquals("roni_proposee", image.getString("etat"));
        assertEquals("CT", image.getString("modalite"));
        assertEquals(512, image.getInt("lignes"));
        assertTrue(image.getJsonObject("roni").getInt("blocs") >= 290);
        assertEquals("4", image.getJsonObject("roni").getString("versionProfil"));
        assertEquals(ImageCalls.digest(file), "sha-256=:" + java.util.Base64.getEncoder()
                .encodeToString(HexFormat.of().parseHex(image.getString("sha256"))) + ":");
        assertFalse(image.toString().contains("SYNTHETIQUE") || image.toString().contains("DESCRIPTION"));
        String reference = image.getString("referenceDossier");
        assertFalse(reference.equals(id));

        // Le disque ne contient qu'un fichier chiffré, sans nom ni octet du DICOM.
        assertEquals(1, platform.storedFiles().size());
        String stored = Files.readString(platform.storedFiles().getFirst(), StandardCharsets.ISO_8859_1);
        assertFalse(stored.contains("NOMSYNTHETIQUE") || stored.contains("DICM"));

        JsonObject page = json(http.as(specialist).get("/images"));
        assertFalse(page.containsKey("suivant"));
        JsonArray list = page.getJsonArray("images");
        assertEquals(1, list.size());
        assertEquals(id, list.getJsonObject(0).getString("id"));
        assertFalse(list.getJsonObject(0).containsKey("referenceDossier"));
        assertFalse(json(http.get("/images/" + id)).containsKey("referenceDossier"), "clinicien seulement");
        assertEquals(reference, json(http.as(clinician).get("/images/" + id)).getString("referenceDossier"));

        for (String path : List.of("/apercu", "/roni-masque")) {
            MockHttpResponse png = http.get("/images/" + id + path);
            assertEquals(200, png.getStatus());
            assertEquals("image/png", String.valueOf(png.getOutputHeaders().getFirst("Content-Type")));
            assertEquals("no-store", String.valueOf(png.getOutputHeaders().getFirst("Cache-Control")));
        }
        assertArrayEquals(PreviewRenderer.preview(pixels), http.get("/images/" + id + "/apercu").getOutput());

        assertEquals("marquable", json(http.as(specialist).decide(id, VALIDATE)).getString("etat"));
        assertEquals(409, http.decide(id, VALIDATE).getStatus());
        assertEquals(409, http.decide(id, "{\"decision\":\"refuser\",\"motif\":\"autre\"}").getStatus());
        assertEquals(List.of("FILE_IMPORTED IMPORT:" + id + " SUCCESS",
                "ROI_VALIDATED RONI_VALIDATED:" + id + " SUCCESS"), platform.trail(clinician.tid()));
    }

    @Tag("SEC03")
    @Test
    @DisplayName("SEC03 : image d'un autre établissement → 404 partout, identique à une image inexistante, sans effet")
    void otherTenant() throws Exception {
        String id = imported(DicomPipelineSupport.fichier(PipelineSupport.normalImage())).getString("id");
        http.as(stranger);
        assertEquals("{\"images\":[]}", http.get("/images").getContentAsString());
        String unknown = http.get("/images/" + UUID.randomUUID()).getContentAsString();
        for (String path : List.of("", "/apercu", "/roni-masque")) {
            MockHttpResponse r = http.get("/images/" + id + path);
            assertEquals(404, r.getStatus(), path);
            assertEquals(unknown, r.getContentAsString());
        }
        assertEquals(404, http.decide(id, VALIDATE).getStatus());
        assertEquals("roni_proposee", json(http.as(clinician).get("/images/" + id)).getString("etat"));
        assertEquals(List.of(), platform.trail(stranger.tid()));
    }

    @Tag("SEC-M02")
    @Tag("BF12")
    @Test
    @DisplayName("SEC-M02 : refus motivé → non marquable, compté au journal ; le masque reste consultable")
    void refusal() throws Exception {
        String id = imported(DicomPipelineSupport.fichier(PipelineSupport.normalImage())).getString("id");
        JsonObject after = json(http.decide(id, "{\"decision\":\"refuser\",\"motif\":\"texte_incruste\"}"));
        assertEquals("non_marquable", after.getString("etat"));
        assertEquals("roni_refusee", after.getString("motifNonMarquable"));
        assertEquals("ROI_REFUSED RONI_REFUSED:" + id + " SUCCESS", platform.trail(clinician.tid()).getLast());
        assertEquals(200, http.get("/images/" + id + "/roni-masque").getStatus());
        assertEquals("texte_incruste|false|" + clinician.sub(), platform.value("SELECT reason || '|' || no_burned_text "
                + "|| '|' || decided_by FROM roni_decision WHERE image_id = ?", UUID.fromString(id)));
    }

    @Tag("SEC-M04")
    @Test
    @DisplayName("SEC-M04 : annotation, overlay, capacité, zone utile, essai de marquage en échec → non marquable ; aperçu interdit si annotation")
    void notMarkable() throws Exception {
        PixelImage normal = PipelineSupport.normalImage();
        Map<String, byte[]> files = Map.of("annotation_incrustee", DicomPipelineSupport.annotationIncrustee(normal),
                "overlay_present", DicomPipelineSupport.overlay(normal),
                "capacite_insuffisante", DicomPipelineSupport.fichier(small()),
                "roi_insuffisante", DicomPipelineSupport.fichier(PipelineSupport.tinyBodyImage()),
                "marquage_impossible", DicomPipelineSupport.fichier(PipelineSupport.unmarkableImage()));
        for (var f : files.entrySet()) {
            JsonObject image = imported(f.getValue());
            String id = image.getString("id");
            assertEquals("non_marquable", image.getString("etat"), f.getKey());
            assertEquals(f.getKey(), image.getString("motifNonMarquable"));
            assertFalse(image.containsKey("roni"));
            assertEquals("annotation_incrustee".equals(f.getKey()) ? 409 : 200,
                    http.get("/images/" + id + "/apercu").getStatus(), f.getKey());
            assertEquals(404, http.get("/images/" + id + "/roni-masque").getStatus());
            assertEquals(409, http.decide(id, VALIDATE).getStatus());
        }
    }

    private static String rows(String table) throws Exception {
        return platform.value("SELECT count(*) FROM " + table);
    }

    @Tag("SEC-M04")
    @Tag("RM05")
    @Test
    @DisplayName("RM05 : essai de marquage à l'import : ni copie, ni clé, ni événement d'émission ; un seul événement, l'import")
    void trialLeavesNothing() throws Exception {
        String keys = rows("kek_key") + "|" + rows("signing_key");
        String copies = rows("emission") + "|" + rows("reception") + "|" + rows("processing_job");
        String impossible = imported(DicomPipelineSupport.fichier(PipelineSupport.unmarkableImage())).getString("id");
        String markable = imported(DicomPipelineSupport.fichier(PipelineSupport.normalImage())).getString("id");
        assertEquals(keys, rows("kek_key") + "|" + rows("signing_key"));
        assertEquals(copies, rows("emission") + "|" + rows("reception") + "|" + rows("processing_job"));
        assertEquals(2, platform.storedFiles().size(), "les deux originaux");
        assertEquals(List.of("FILE_IMPORTED IMPORT:" + impossible + " SUCCESS", "FILE_IMPORTED IMPORT:" + markable + " SUCCESS"),
                platform.trail(clinician.tid()));
    }

    private void overloaded(MockHttpResponse r, String label) throws Exception {
        assertEquals(503, r.getStatus(), label);
        assertEquals("15", String.valueOf(r.getOutputHeaders().getFirst("Retry-After")), label);
        assertEquals("about:blank", json(r).getString("type"), label);
        assertEquals("{\"images\":[]}", http.as(clinician).get("/images").getContentAsString(), label);
        assertEquals(List.of(), platform.storedFiles(), label);
        assertEquals(List.of(), platform.trail(clinician.tid()), label);
    }

    @Tag("SEC08")
    @Tag("RM05")
    @Test
    @DisplayName("RM05 SEC08 : essai interrompu, à chaque étape ou faute de place : 503 comme une surcharge, image jamais déclarée non marquable")
    void interruptedTrialProvesNothing() throws Exception {
        byte[] file = DicomPipelineSupport.fichier(PipelineSupport.unmarkableImage());
        byte[] good = DicomPipelineSupport.fichier(PipelineSupport.normalImage());
        for (int step = 1; step <= 4; step++) {
            AtomicInteger left = new AtomicInteger(step);
            ProcessingQueue slow = new ProcessingQueue(Runnable::run,
                    () -> left.getAndDecrement() > 0 ? 0 : Duration.ofSeconds(31).toNanos());
            overloaded(calls(platform.chain(), slow).as(clinician).post(good), "étape " + step);
        }
        ProcessingQueue busy = new ProcessingQueue(Runnable::run);
        CountDownLatch inside = new CountDownLatch(ProcessingQueue.COMPUTATIONS);
        CountDownLatch release = new CountDownLatch(1);
        try (var pool = Executors.newFixedThreadPool(ProcessingQueue.COMPUTATIONS)) {
            for (int i = 0; i < ProcessingQueue.COMPUTATIONS; i++) {
                pool.submit(() -> queueHeld(busy, inside, release));
            }
            assertTrue(inside.await(20, TimeUnit.SECONDS));
            // L'attente d'une place (30 s) est interrompue, comme à l'arrêt du serveur.
            AtomicReference<MockHttpResponse> answer = new AtomicReference<>();
            Thread request = new Thread(() -> answer.set(calls(platform.chain(), busy).as(clinician).post(file)));
            request.start();
            for (int i = 0; i < 1000 && request.getState() != Thread.State.TIMED_WAITING; i++) {
                Thread.sleep(10);
            }
            request.interrupt();
            request.join(20_000);
            overloaded(answer.get(), "places prises");
            release.countDown();
        }
        assertEquals("marquage_impossible", imported(file).getString("motifNonMarquable"), "l'essai complet, lui, conclut");
    }

    private static void queueHeld(ProcessingQueue queue, CountDownLatch inside, CountDownLatch release) {
        queue.compute(() -> {
            inside.countDown();
            try {
                release.await(40, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        });
    }

    @Tag("RM05")
    @Tag("AC09")
    @Test
    @DisplayName("RM05 AC09 : statut « non marquable » calculé par le système ; aucune décision ni aucun champ ne le force")
    void statusNotForced() throws Exception {
        JsonObject image = imported(DicomPipelineSupport.fichier(small()));
        String id = image.getString("id");
        for (MedImagePrincipal who : List.of(clinician, specialist)) {
            http.as(who);
            assertEquals(409, http.decide(id, VALIDATE).getStatus());
            assertEquals(409, http.decide(id, "{\"decision\":\"refuser\",\"motif\":\"autre\"}").getStatus());
            for (String forced : List.of("{\"etat\":\"marquable\"}", VALIDATE.replace("}", ",\"etat\":\"marquable\"}"),
                    VALIDATE.replace("}", ",\"forcer\":true}"), "{\"decision\":\"marquable\"}")) {
                assertEquals(400, http.decide(id, forced).getStatus(), forced);
            }
        }
        JsonObject after = json(http.as(clinician).get("/images/" + id));
        assertEquals("non_marquable", after.getString("etat"));
        assertEquals("capacite_insuffisante", after.getString("motifNonMarquable"));
        assertEquals("0", platform.value("SELECT count(*) FROM roni_decision WHERE image_id = ?", UUID.fromString(id)));
    }

    @Tag("SEC07")
    @Test
    @DisplayName("SEC-D02 : fichiers refusés → 422, un seul événement chacun, alerte A2 au troisième, rien d'enregistré")
    void rejected() throws Exception {
        byte[] exe = DicomPipelineSupport.preambuleExecutable(small());
        byte[] good = DicomPipelineSupport.fichier(small());
        byte[] cut = java.util.Arrays.copyOf(good, good.length - 100);
        for (byte[] bad : new byte[][] {exe, new byte[500], cut}) {
            assertEquals(422, http.as(clinician).post(bad).getStatus());
        }
        assertEquals(List.of("FILE_REJECTED SUSPICIOUS_FILE:dicom_suspicious_preamble FAILURE",
                "FILE_REJECTED IMPORT:not_dicom FAILURE", "FILE_REJECTED IMPORT:pixel_data_truncated FAILURE"),
                platform.trail(clinician.tid()).stream().filter(e -> e.startsWith("FILE")).toList());
        assertEquals(1, platform.trail(clinician.tid()).stream().filter(e -> e.startsWith("ALERT_RAISED")).count());
        assertEquals("{\"images\":[]}", http.get("/images").getContentAsString());
        assertEquals(List.of(), platform.storedFiles());
    }

    @Test
    @DisplayName("Journal indisponible : import et décision refusés (503), aucun fichier ni changement")
    void auditUnavailable() throws Exception {
        String id = imported(DicomPipelineSupport.fichier(PipelineSupport.normalImage())).getString("id");
        ImageCalls broken = calls(e -> {
            throw new IllegalStateException("journal arrêté");
        }).as(clinician);
        assertEquals(503, broken.post(DicomPipelineSupport.fichier(PipelineSupport.normalImage())).getStatus());
        assertEquals(503, broken.decide(id, VALIDATE).getStatus());
        assertEquals(1, platform.storedFiles().size());
        assertEquals("roni_proposee", json(http.get("/images/" + id)).getString("etat"));
    }

    @Test
    @DisplayName("Deux décisions en même temps : une seule enregistrée, l'autre 409")
    void concurrentDecisions() throws Exception {
        String id = imported(DicomPipelineSupport.fichier(PipelineSupport.normalImage())).getString("id");
        AuditSink chain = platform.chain();
        List<Callable<Integer>> both = List.of(() -> calls(chain).as(clinician).decide(id, VALIDATE).getStatus(),
                () -> calls(chain).as(specialist).decide(id, "{\"decision\":\"refuser\",\"motif\":\"autre\"}")
                        .getStatus());
        List<Integer> statuses = new ArrayList<>();
        try (var pool = Executors.newFixedThreadPool(2)) {
            for (var f : pool.invokeAll(both)) {
                statuses.add(f.get());
            }
        }
        assertEquals(List.of(200, 409), statuses.stream().sorted().toList());
    }

    @Test
    @DisplayName("Fichier chiffré altéré ou échangé : aperçu refusé, aucun octet rendu")
    void tamperedFile() throws Exception {
        String id = imported(DicomPipelineSupport.fichier(PipelineSupport.normalImage())).getString("id");
        Path file = platform.storedFiles().getFirst();
        byte[] bytes = Files.readAllBytes(file);
        bytes[bytes.length / 2] ^= 1;
        Files.write(file, bytes);
        for (String path : List.of("/apercu", "/roni-masque")) {
            MockHttpResponse r = http.get("/images/" + id + path);
            assertEquals(500, r.getStatus());
            assertTrue(r.getContentAsString().contains("Erreur interne"), "corps générique");
        }
        assertEquals(List.of("ORIGINAL_HASH_MISMATCH INTEGRITY_FAILURE:" + id + " FAILURE", "ALERT_RAISED A6 SUCCESS"),
                platform.trail(clinician.tid()).stream().filter(e -> !e.startsWith("FILE")).distinct().toList());
    }

    @Test
    @DisplayName("Liste : pages par curseur, dans l'ordre, sans perte ni doublon ; curseur d'un autre établissement sans effet")
    void pages() throws Exception {
        List<String> expected = new ArrayList<>();
        for (int i = 0; i < 5; i++) {
            expected.addFirst(imported(DicomPipelineSupport.fichier(small())).getString("id"));
        }
        // Trois images à la même date : l'identifiant les départage.
        for (String id : expected.subList(1, 4)) {
            platform.sql("UPDATE image SET imported_at = '2026-01-01T10:00:00.123456Z' WHERE id = ?::uuid", id);
        }
        List<String> seen = new ArrayList<>();
        String next = null;
        int pages = 0;
        do {
            JsonObject page = json(http.as(specialist).get("/images?taille=2" + (next == null ? "" : "&curseur=" + next)));
            page.getJsonArray("images").forEach(i -> seen.add(i.asJsonObject().getString("id")));
            next = page.getString("suivant", null);
            pages++;
            if (pages == 1) {
                JsonObject other = json(http.as(stranger).get("/images?curseur=" + next));
                assertTrue(other.getJsonArray("images").isEmpty(), "un curseur n'ouvre aucun accès");
            }
        } while (next != null);
        assertEquals(3, pages);
        assertEquals(5, Set.copyOf(seen).size());
        assertEquals(List.of(expected.get(0), expected.get(4)), seen.subList(0, 2), "les plus récentes d'abord");
        assertEquals(expected.subList(1, 4).stream().sorted().toList(), seen.subList(2, 5));
    }

    @Test
    @DisplayName("Établissement sans KEK : import refusé en 503 « Service non configuré », corps non lu, audit et alerte")
    void siteWithoutKey() throws Exception {
        MedImagePrincipal who = TestPlatform.principal(platform.bareSite(), Roles.CLINICIEN);
        MockHttpResponse r = http.as(who).post(DicomPipelineSupport.fichier(small()));
        assertEquals(503, r.getStatus());
        assertEquals("urn:medimage:problem:service-not-configured", json(r).getString("type"));
        assertFalse(r.getOutputHeaders().containsKey("Retry-After"));
        assertEquals(List.of("SERVICE_NOT_CONFIGURED SERVICE_NOT_CONFIGURED:kek_active FAILURE",
                "ALERT_RAISED SERVICE_NOT_CONFIGURED SUCCESS"), platform.trail(who.tid()));
        assertEquals(List.of(), platform.storedFiles());
        assertEquals(200, http.get("/images").getStatus(), "la consultation reste possible");
    }

    @Test
    @DisplayName("Deuxième personne : par défaut la même personne valide ; politique active, elle est refusée, une autre non")
    void secondPerson() throws Exception {
        byte[] file = DicomPipelineSupport.fichier(PipelineSupport.normalImage());
        JsonObject first = imported(file);
        assertFalse(first.containsKey("validationAutrePersonne"));
        assertEquals("marquable", json(http.decide(first.getString("id"), VALIDATE)).getString("etat"));

        platform.admin(clinician.tid(), "second-person", "--active", "on");
        JsonObject image = imported(file);
        String id = image.getString("id");
        assertTrue(image.getBoolean("validationAutrePersonne"));
        MockHttpResponse refused = http.decide(id, VALIDATE);
        assertEquals(409, refused.getStatus());
        assertEquals("urn:medimage:problem:second-person-required", json(refused).getString("type"));
        assertEquals("ROI_VALIDATED RONI_VALIDATED:" + id + " FAILURE", platform.trail(clinician.tid()).getLast());
        assertEquals("roni_proposee", json(http.get("/images/" + id)).getString("etat"));

        JsonObject seen = json(http.as(specialist).get("/images/" + id));
        assertFalse(seen.containsKey("validationAutrePersonne"));
        JsonObject done = json(http.decide(id, VALIDATE));
        assertEquals("marquable", done.getString("etat"));

        // Un refus reste permis à la personne qui a importé.
        String other = json(http.as(clinician).post(file)).getString("id");
        assertEquals("non_marquable", json(http.decide(other, "{\"decision\":\"refuser\",\"motif\":\"autre\"}"))
                .getString("etat"));
        platform.admin(clinician.tid(), "second-person", "--active", "off");
        assertEquals("marquable", json(http.decide(imported(file).getString("id"), VALIDATE)).getString("etat"));
    }
}
