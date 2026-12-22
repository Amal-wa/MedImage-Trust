package tn.medimagetrust.api.images;

import jakarta.json.Json;
import jakarta.json.JsonArray;
import jakarta.json.JsonObject;
import jakarta.persistence.EntityManagerFactory;
import org.jboss.resteasy.mock.MockHttpResponse;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.medimagetrust.api.cli.AdminRuns;
import tn.medimagetrust.api.data.ApiPersistence;
import tn.medimagetrust.api.data.PostgresAuditStore;
import tn.medimagetrust.api.jobs.ProcessingQueue;
import tn.medimagetrust.api.keys.KekStore;
import tn.medimagetrust.api.keys.StoreMasks;
import tn.medimagetrust.api.rest.AuditChainSink;
import tn.medimagetrust.api.rest.ImageCalls;
import tn.medimagetrust.api.storage.EncryptedFileStore;
import tn.medimagetrust.audit.AlertEngine;
import tn.medimagetrust.audit.AuditLog;
import tn.medimagetrust.audit.InMemoryAlertSink;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.db.testsupport.PostgresSupport;
import tn.medimagetrust.dicom.DicomPipelineSupport;
import tn.medimagetrust.embedding.Photometric;
import tn.medimagetrust.embedding.PipelineSupport;
import tn.medimagetrust.embedding.PixelImage;

import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.time.Clock;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.Executors;
import java.util.stream.Stream;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Import et RONI par l'API, sur PostgreSQL, avec le vrai magasin de KEK et de vrais fichiers chiffrés. */
@Tag("postgres")
@DisplayName("Images : import, aperçu, masque et décision RONI, de l'appel HTTP à la base")
class ImagePostgresTest {

    private static final String VALIDATE = "{\"decision\":\"valider\",\"aucunTexteIncruste\":true}";

    private static PostgresSupport db;
    private static String unavailable;
    private static EntityManagerFactory unit;
    private static DataSessions api;

    @TempDir
    Path dir;
    private Path data;
    private KekStore keks;
    private MedImagePrincipal clinician;
    private MedImagePrincipal specialist;
    private MedImagePrincipal stranger;
    private ImageCalls http;

    @BeforeAll
    static void open() throws Exception {
        try {
            db = PostgresSupport.open();
        } catch (org.opentest4j.TestAbortedException e) {
            unavailable = e.getMessage();
            return;
        }
        unit = ApiPersistence.open(db.jdbcUrl(), db.user("api"), db.password(),
                Map.of("hibernate.connection.pool_size", "8"));
        api = new DataSessions(() -> unit);
    }

    @AfterAll
    static void close() throws Exception {
        if (db != null) {
            unit.close();
            db.close();
        }
    }

    @BeforeEach
    void prepare() throws Exception {
        Assumptions.assumeTrue(unavailable == null, unavailable);
        data = Files.createDirectory(dir.resolve("data"));
        if (posix()) {
            Files.setPosixFilePermissions(data, PosixFilePermissions.fromString("rwx------"));
        }
        Path store = dir.resolve("kek-store.cs");
        StoreMasks.write(store, UUID.randomUUID().toString());
        keks = new KekStore(Map.of(KekStore.PATH_PROPERTY, store.toString())::get, Clock.systemUTC());
        UUID a = site();
        UUID b = site();
        clinician = principal(a, Roles.CLINICIEN);
        specialist = principal(a, Roles.SPECIALISTE);
        stranger = principal(b, Roles.CLINICIEN);
        http = calls(chain());
    }

    private boolean posix() {
        return dir.getFileSystem().supportedFileAttributeViews().contains("posix");
    }

    private static AuditSink chain() {
        return new AuditChainSink(t -> new AuditLog(new PostgresAuditStore(api, t), new AlertEngine(),
                new InMemoryAlertSink()));
    }

    private ImageCalls calls(AuditSink audit) {
        ProcessingQueue queue = new ProcessingQueue(Runnable::run);
        EncryptedFileStore files =
                new EncryptedFileStore(Map.of(EncryptedFileStore.ROOT_PROPERTY, data.toString())::get);
        return new ImageCalls(new ImageService(api, keks, files, queue, audit, Clock.systemUTC()), queue, audit);
    }

    private static MedImagePrincipal principal(UUID tenant, String role) {
        return new MedImagePrincipal(UUID.randomUUID().toString(), tenant, Set.of(role), null, null, List.of(), "jti");
    }

    /** Établissement déclaré, avec sa KEK, par l'outil d'administration. */
    private UUID site() throws Exception {
        UUID tenant = UUID.randomUUID();
        try (Connection c = db.admin();
             PreparedStatement t = c.prepareStatement("INSERT INTO tenant (id, name) VALUES (?, ?)")) {
            t.setObject(1, tenant);
            t.setString(2, "t-" + tenant.toString().substring(0, 13));
            t.executeUpdate();
        }
        Path pass = dir.resolve("db.pass");
        Files.writeString(pass, db.password() + "\n");
        if (posix()) {
            Files.setPosixFilePermissions(pass, PosixFilePermissions.fromString("rw-------"));
        }
        for (List<String> command : List.of(List.of("issuer", "--label", "Site"), List.of("key-new"))) {
            List<String> args = new ArrayList<>(command);
            args.addAll(List.of("--tenant", tenant.toString(), "--jdbc-url", db.jdbcUrl(), "--db-user",
                    db.user("admin"), "--db-password-file", pass.toString()));
            AdminRuns.run(keks, args.toArray(String[]::new));
        }
        return tenant;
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

    private static List<String> trail(UUID tenant) {
        return new PostgresAuditStore(api, tenant).range(1, 1000).stream()
                .filter(e -> !e.event().type().name().equals("KEY_REGISTRY_CHANGE"))
                .map(e -> e.event().type() + " " + e.event().resource() + " " + e.event().result()).toList();
    }

    private List<Path> storedFiles() throws Exception {
        try (Stream<Path> s = Files.walk(data)) {
            return s.filter(Files::isRegularFile).toList();
        }
    }

    private static PixelImage small() {
        return PixelImage.fromInts(64, 64, 12, Photometric.MONOCHROME2, new int[64 * 64], false, false);
    }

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
        assertEquals(1, storedFiles().size());
        String stored = Files.readString(storedFiles().getFirst(), StandardCharsets.ISO_8859_1);
        assertFalse(stored.contains("NOMSYNTHETIQUE") || stored.contains("DICM"));

        JsonArray list = Json.createReader(new StringReader(http.as(specialist).get("/images").getContentAsString()))
                .readArray();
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
                "ROI_VALIDATED RONI_VALIDATED:" + id + " SUCCESS"), trail(clinician.tid()));
    }

    @Test
    @DisplayName("SEC03 : image d'un autre établissement → 404 partout, identique à une image inexistante, sans effet")
    void otherTenant() throws Exception {
        String id = imported(DicomPipelineSupport.fichier(PipelineSupport.normalImage())).getString("id");
        http.as(stranger);
        assertEquals("[]", http.get("/images").getContentAsString());
        String unknown = http.get("/images/" + UUID.randomUUID()).getContentAsString();
        for (String path : List.of("", "/apercu", "/roni-masque")) {
            MockHttpResponse r = http.get("/images/" + id + path);
            assertEquals(404, r.getStatus(), path);
            assertEquals(unknown, r.getContentAsString());
        }
        assertEquals(404, http.decide(id, VALIDATE).getStatus());
        assertEquals("roni_proposee", json(http.as(clinician).get("/images/" + id)).getString("etat"));
        assertEquals(List.of(), trail(stranger.tid()));
    }

    @Test
    @DisplayName("SEC-M02 : refus motivé → non marquable, compté au journal ; le masque reste consultable")
    void refusal() throws Exception {
        String id = imported(DicomPipelineSupport.fichier(PipelineSupport.normalImage())).getString("id");
        JsonObject after = json(http.decide(id, "{\"decision\":\"refuser\",\"motif\":\"texte_incruste\"}"));
        assertEquals("non_marquable", after.getString("etat"));
        assertEquals("roni_refusee", after.getString("motifNonMarquable"));
        assertEquals("ROI_REFUSED RONI_REFUSED:" + id + " SUCCESS", trail(clinician.tid()).getLast());
        assertEquals(200, http.get("/images/" + id + "/roni-masque").getStatus());
        try (Connection c = db.admin();
             PreparedStatement q = c.prepareStatement("SELECT reason, no_burned_text, decided_by FROM roni_decision "
                     + "WHERE image_id = ?")) {
            q.setObject(1, UUID.fromString(id));
            try (var rs = q.executeQuery()) {
                assertTrue(rs.next());
                assertEquals("texte_incruste", rs.getString(1));
                assertFalse(rs.getBoolean(2));
                assertEquals(clinician.sub(), rs.getString(3));
            }
        }
    }

    @Test
    @DisplayName("SEC-M04 : annotation, overlay, capacité insuffisante → non marquable ; aperçu interdit si annotation")
    void notMarkable() throws Exception {
        PixelImage normal = PipelineSupport.normalImage();
        Map<String, byte[]> files = Map.of("annotation_incrustee", DicomPipelineSupport.annotationIncrustee(normal),
                "overlay_present", DicomPipelineSupport.overlay(normal),
                "capacite_insuffisante", DicomPipelineSupport.fichier(small()));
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
                trail(clinician.tid()).stream().filter(e -> e.startsWith("FILE")).toList());
        assertEquals(1, trail(clinician.tid()).stream().filter(e -> e.startsWith("ALERT_RAISED")).count());
        assertEquals("[]", http.get("/images").getContentAsString());
        assertEquals(List.of(), storedFiles());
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
        assertEquals(1, storedFiles().size());
        assertEquals("roni_proposee", json(http.get("/images/" + id)).getString("etat"));
    }

    @Test
    @DisplayName("Deux décisions en même temps : une seule enregistrée, l'autre 409")
    void concurrentDecisions() throws Exception {
        String id = imported(DicomPipelineSupport.fichier(PipelineSupport.normalImage())).getString("id");
        AuditSink chain = chain();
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
        Path file = storedFiles().getFirst();
        byte[] bytes = Files.readAllBytes(file);
        bytes[bytes.length / 2] ^= 1;
        Files.write(file, bytes);
        for (String path : List.of("/apercu", "/roni-masque")) {
            MockHttpResponse r = http.get("/images/" + id + path);
            assertEquals(500, r.getStatus());
            assertTrue(r.getContentAsString().contains("Erreur interne"), "corps générique");
        }
    }
}
