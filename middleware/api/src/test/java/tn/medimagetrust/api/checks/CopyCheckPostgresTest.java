package tn.medimagetrust.api.checks;

import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;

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
import tn.medimagetrust.api.emission.EmissionService;
import tn.medimagetrust.api.emission.ReceptionService;
import tn.medimagetrust.api.images.ImageService;
import tn.medimagetrust.api.jobs.ProcessingQueue;
import tn.medimagetrust.api.rest.ImageCalls;
import tn.medimagetrust.api.storage.StoredDicom;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.dicom.DicomPipelineSupport;
import tn.medimagetrust.embedding.EmbeddingProfile;
import tn.medimagetrust.embedding.Partitions;
import tn.medimagetrust.embedding.PipelineSupport;
import tn.medimagetrust.embedding.RoniDetector;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Vérification, extraction du lien et analyse d'une fuite par l'API, sur PostgreSQL, avec de vraies copies émises. */
@Tag("postgres")
@DisplayName("Contrôle d'une copie : vérification, extraction du lien, analyse d'une fuite")
class CopyCheckPostgresTest {

    private static final byte[] ORIGINAL = DicomPipelineSupport.fichier(PipelineSupport.normalImage());

    private static TestPlatform platform;

    @TempDir
    Path dir;
    private MedImagePrincipal clinician;
    private MedImagePrincipal specialist;
    private MedImagePrincipal officer;
    private UUID recipient;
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
        clinician = platform.account(platform.site(), Roles.CLINICIEN);
        specialist = platform.account(platform.site(), Roles.SPECIALISTE);
        officer = TestPlatform.principal(clinician.tid(), Roles.RESPONSABLE_SECURITE);
        recipient = platform.recipient(clinician.tid(), specialist, true);
        http = calls(platform.chain());
    }

    private static ImageCalls calls(AuditSink chain) {
        return calls(chain, new ProcessingQueue(Runnable::run));
    }

    private static ImageCalls calls(AuditSink chain, ProcessingQueue queue) {
        Clock clock = Clock.systemUTC();
        return new ImageCalls(new ImageService(platform.api, platform.keks, platform.files(), queue, chain, clock), queue,
                chain)
                .with(new EmissionService(platform.api, platform.keks, platform.files(), queue, chain, clock),
                        new ReceptionService(platform.api, platform.keks, platform.files(), queue, chain, clock), queue)
                .with(new CopyCheckService(platform.api, platform.keks, platform.files(), chain, clock), queue, chain);
    }

    @Tag("SEC08")
    @Test
    @DisplayName("SEC08 : contrôle de plus de 30 s arrêté : 503, inscrit au journal, aucun verdict enregistré")
    void checkTooLong() throws Exception {
        java.util.concurrent.atomic.AtomicBoolean started = new java.util.concurrent.atomic.AtomicBoolean();
        http = calls(platform.chain(), new ProcessingQueue(Runnable::run, Clock.systemUTC(),
                () -> started.getAndSet(true) ? java.time.Duration.ofSeconds(31).toNanos() : 0));
        MockHttpResponse r = http.as(officer).postFile("/verifications", ORIGINAL);
        assertEquals(503, r.getStatus());
        assertEquals("VERIFICATION_PERFORMED VERIFICATION:timeout FAILURE", platform.trail(officer.tid()).getLast());
        assertEquals("0", platform.value("SELECT count(*) FROM processing_job WHERE tenant_id = ?", officer.tid()));
    }

    private static JsonObject json(MockHttpResponse r) throws Exception {
        return Json.createReader(new StringReader(r.getContentAsString())).readObject();
    }

    private String markable() throws Exception {
        String id = json(http.as(clinician).post(ORIGINAL)).getString("id");
        assertEquals("marquable", json(http.decide(id, "{\"decision\":\"valider\",\"aucunTexteIncruste\":true}"))
                .getString("etat"));
        return id;
    }

    /** Copie émise, telle que son destinataire la télécharge. */
    private record Issued(String id, byte[] file) {
        String uid() {
            return StoredDicom.parse(file).sopInstanceUid();
        }
    }

    private Issued emit(String image, UUID to, MedImagePrincipal receiver) throws Exception {
        MockHttpResponse r = http.as(clinician).emit("{\"imageId\":\"" + image + "\",\"destinataireId\":\"" + to
                + "\",\"modeDegradeAccepte\":true}");
        assertEquals(202, r.getStatus(), r.getContentAsString());
        String id = json(r).getString("id");
        MockHttpResponse copy = http.as(receiver).get("/reception/" + id + "/copie");
        assertEquals(200, copy.getStatus());
        return new Issued(id, copy.getOutput());
    }

    private Issued emit(String image) throws Exception {
        return emit(image, recipient, specialist);
    }

    private void verdict(MedImagePrincipal who, byte[] file, String reason) throws Exception {
        MockHttpResponse r = http.as(who).postFile("/verifications", file);
        assertEquals(202, r.getStatus(), r.getContentAsString());
        JsonObject v = json(r);
        assertEquals("preuve_valide".equals(reason) ? "conforme" : "non_conforme", v.getString("verdict"), v::toString);
        assertEquals(reason, v.getString("motif", null));
        assertEquals("termine", v.getString("etat"));
        assertEquals(HexFormat.of().formatHex(StoredDicom.sha256(file)), v.getString("sha256"));
        assertEquals("/api/verifications/" + v.getString("id"),
                String.valueOf(r.getOutputHeaders().getFirst("Location")));
        assertEquals(v, json(http.get("/verifications/" + v.getString("id"))));
    }

    /** Position, dans le fichier, du pixel {@code i} : les pixels, sur 2 octets, finissent le fichier. */
    private static int at(byte[] file, int i) {
        return file.length - 2 * StoredDicom.parse(file).image().pixelCount() + 2 * i;
    }

    private static byte[] flip(byte[] file, int pixel) {
        byte[] out = file.clone();
        out[at(file, pixel)] ^= 1;
        return out;
    }

    private static byte[] pixels(byte[] file) {
        return java.util.Arrays.copyOfRange(file, at(file, 0), file.length);
    }

    private static Partitions partitions() {
        return Partitions.of(RoniDetector.detect(StoredDicom.parse(ORIGINAL).image()));
    }

    /** Premier pixel d'un bloc. */
    private static int first(Partitions p, int block) {
        return (block / p.blockCols()) * EmbeddingProfile.BLOCK * p.cols() + (block % p.blockCols()) * EmbeddingProfile.BLOCK;
    }

    // ---------------------------------------------------------------------------------------------- vérification

    @Tag("BF06")
    @Test
    @DisplayName("CU06 : copie reçue conforme, pour le destinataire et pour un responsable sécurité ; résultat au demandeur seul")
    void conformant() throws Exception {
        Issued copy = emit(markable());
        verdict(specialist, copy.file(), "preuve_valide");
        verdict(officer, copy.file(), "preuve_valide");
        assertTrue(platform.trail(specialist.tid()).getLast().startsWith("VERIFICATION_PERFORMED VERIFICATION:"));
        String id = json(http.as(specialist).postFile("/verifications", copy.file())).getString("id");
        for (MedImagePrincipal other : List.of(officer, platform.account(specialist.tid(), Roles.SPECIALISTE))) {
            assertEquals(404, http.as(other).get("/verifications/" + id).getStatus());
        }
        assertEquals(404, http.as(officer).get("/analyses/" + id).getStatus());
        assertEquals("0", platform.value("SELECT count(*) FROM image WHERE tenant_id = ?", specialist.tid()),
                "le fichier vérifié n'est pas gardé");
    }

    @Tag("SEC-D03")
    @Test
    @DisplayName("Copie altérée : motif de la zone touchée ; original et copie inconnue : non conforme, sans autre détail")
    void altered() throws Exception {
        String image = markable();
        Issued copy = emit(image);
        Partitions p = partitions();
        int center = StoredDicom.parse(ORIGINAL).image().pixelCount() / 2 + p.cols() / 2;
        verdict(specialist, flip(copy.file(), center), "roi_modifiee");
        verdict(specialist, flip(copy.file(), first(p, p.sBlocks()[0])), "partition_s_modifiee");
        verdict(specialist, ORIGINAL, null);

        // Fichier hors DICOM, puis copie non marquée connue du registre.
        verdict(specialist, "pas un fichier DICOM".getBytes(StandardCharsets.US_ASCII), "format_invalide");
        platform.admin(clinician.tid(), "policy", "--degraded", "on");
        String refused = json(http.as(clinician).post(ORIGINAL)).getString("id");
        assertEquals("non_marquable", json(http.decide(refused, "{\"decision\":\"refuser\",\"motif\":\"autre\"}"))
                .getString("etat"));
        verdict(specialist, emit(refused).file(), "preuve_absente");
    }

    @Test
    @DisplayName("Copie portant l'identifiant d'une autre : sa preuve, pourtant valide, n'est pas celle du registre")
    void otherIdentifier() throws Exception {
        String image = markable();
        Issued a = emit(image);
        Issued b = emit(image);
        // Réécriture DICOM, et non remplacement de texte : la longueur d'un UID varie d'une copie à l'autre.
        byte[] forged = DicomPipelineSupport.sousIdentifiant(a.file(), b.uid());
        assertEquals(b.uid(), StoredDicom.parse(forged).sopInstanceUid());
        // Seul l'identifiant change : sous le sien, la copie ainsi réécrite garde sa preuve.
        assertArrayEquals(pixels(a.file()), pixels(forged));
        verdict(specialist, DicomPipelineSupport.sousIdentifiant(a.file(), a.uid()), "preuve_valide");
        verdict(specialist, forged, "preuve_absente");
    }

    @Tag("SEC-K05")
    @Test
    @DisplayName("Clé révoquée : conforme pour une copie inscrite avant, « clé révoquée » si la révocation est antérieure")
    void revokedKey() throws Exception {
        Issued copy = emit(markable());
        String key = " WHERE kid = (SELECT signing_kid FROM emission WHERE id = ?)";
        platform.sql("UPDATE signing_key SET revocation_reason = 'compromission'" + key, UUID.fromString(copy.id()));
        verdict(specialist, copy.file(), "preuve_valide");

        // Autre établissement, dont la clé était déjà révoquée à la date d'inscription de la copie. La base date elle-même
        // une révocation et refuse d'émettre avec une clé révoquée : le test contourne ses déclencheurs, sur une connexion.
        clinician = platform.account(platform.site(), Roles.CLINICIEN);
        UUID to = platform.recipient(clinician.tid(), specialist, true);
        Issued late = emit(markable(), to, specialist);
        platform.sql("SET session_replication_role = replica; UPDATE signing_key SET revocation_reason = 'compromission',"
                + " revoked_at = valid_from" + key, UUID.fromString(late.id()));
        verdict(specialist, late.file(), "cle_revoquee");
    }

    @Test
    @DisplayName("Envoi mal annoncé : 400, 413 ou 422 ; empreinte différente inscrite au journal, rien n'est enregistré")
    void badUploads() throws Exception {
        for (String path : List.of("/verifications", "/analyses?imageId=" + UUID.randomUUID())) {
            http.as(officer);
            assertEquals(400, http.post(path, ORIGINAL, null, "10", "application/dicom").getStatus());
            assertEquals(400, http.post(path, ORIGINAL, ImageCalls.digest(ORIGINAL), null, "application/dicom").getStatus());
            assertEquals(413, http.post(path, ORIGINAL, ImageCalls.digest(ORIGINAL), "83886081", "application/dicom")
                    .getStatus());
            assertEquals(415, http.post(path, ORIGINAL, ImageCalls.digest(ORIGINAL), "10", "text/plain").getStatus());
        }
        String length = Integer.toString(ORIGINAL.length);
        assertEquals(422, http.post("/verifications", ORIGINAL, ImageCalls.digest(new byte[1]), length, "application/dicom")
                .getStatus());
        assertEquals("VERIFICATION_PERFORMED VERIFICATION:digest_mismatch FAILURE", platform.trail(officer.tid()).getLast());
        assertEquals("0", platform.value("SELECT count(*) FROM processing_job WHERE tenant_id = ?", officer.tid()));
    }

    @Test
    @DisplayName("Journal indisponible : 503, aucun verdict rendu ni enregistré")
    void auditUnavailable() throws Exception {
        Issued copy = emit(markable());
        ImageCalls broken = calls(e -> {
            throw new IllegalStateException("journal arrêté");
        }).as(officer);
        MockHttpResponse r = broken.postFile("/verifications", copy.file());
        assertEquals(503, r.getStatus());
        assertFalse(r.getContentAsString().contains("verdict"));
        assertEquals("0", platform.value("SELECT count(*) FROM verification_result WHERE tenant_id = ?", officer.tid()));
    }

    // ---------------------------------------------------------------------------------------------- extraction du lien

    @Tag("SEC-D01")
    @Tag("BF05")
    @Test
    @DisplayName("CU05 : clinicien habilité de l'établissement émetteur → référence de dossier de l'image, inscrite au journal")
    void link() throws Exception {
        String image = markable();
        Issued copy = emit(image);
        platform.capability(clinician, "extraction_lien", true);
        MockHttpResponse r = http.as(clinician).postFile("/extractions-lien", copy.file());
        assertEquals(200, r.getStatus());
        JsonObject link = json(r);
        assertEquals(platform.value("SELECT case_ref FROM image WHERE id = ?", UUID.fromString(image)),
                link.getString("reference"));
        assertEquals(HexFormat.of().formatHex(StoredDicom.sha256(copy.file())), link.getString("sha256"));
        List<String> trail = platform.trail(clinician.tid());
        assertEquals("EXTRACTION_PERFORMED EXTRACTION:" + copy.id() + " SUCCESS", trail.getLast());
        assertTrue(trail.stream().noneMatch(e -> e.contains(link.getString("reference"))));
    }

    @Tag("SEC07")
    @Test
    @DisplayName("CUS05 : sans habilitation, sans clé, copie altérée ou sans lien → même 404 ; alerte A3 au troisième refus")
    void noLink() throws Exception {
        Issued copy = emit(markable());
        MockHttpResponse denied = http.as(clinician).postFile("/extractions-lien", copy.file());
        assertEquals(404, denied.getStatus());
        assertEquals("EXTRACTION_DENIED EXTRACTION:not_entitled DENIED", platform.trail(clinician.tid()).getLast());

        platform.capability(clinician, "extraction_lien", true);
        int center = StoredDicom.parse(ORIGINAL).image().pixelCount() / 2 + partitions().cols() / 2;
        for (byte[] file : List.of(ORIGINAL, flip(copy.file(), center))) {
            MockHttpResponse r = http.as(clinician).postFile("/extractions-lien", file);
            assertEquals(404, r.getStatus());
            assertEquals(denied.getContentAsString(), r.getContentAsString());
        }
        assertEquals("ALERT_RAISED A3:" + clinician.sub() + " SUCCESS", platform.trail(clinician.tid()).getLast());

        // Clinicien habilité de l'établissement destinataire : la copie est valide, mais la clé n'est pas la sienne.
        MedImagePrincipal other = platform.account(specialist.tid(), Roles.CLINICIEN);
        platform.capability(other, "extraction_lien", true);
        MockHttpResponse r = http.as(other).postFile("/extractions-lien", copy.file());
        assertEquals(404, r.getStatus());
        assertEquals(denied.getContentAsString(), r.getContentAsString());
        assertEquals("EXTRACTION_DENIED EXTRACTION:no_link DENIED", platform.trail(other.tid()).getLast());
        assertEquals(422, http.postFile("/extractions-lien", new byte[] {1, 2, 3}).getStatus());
    }

    @Tag("RM02")
    @Test
    @DisplayName("P5 : copie de recherche, lien extrait seulement si le protocole autorisait le jeton (RM02)")
    void researchLink() throws Exception {
        MedImagePrincipal researcher = platform.account(specialist.tid(), Roles.CHERCHEUR);
        UUID laboratory = platform.recipient(clinician.tid(), researcher, true, "recherche");
        platform.capability(clinician, "export_recherche", true);
        platform.capability(clinician, "extraction_lien", true);
        String image = markable();
        for (boolean token : new boolean[] {true, false}) {
            UUID protocol = platform.protocol(clinician.tid(), laboratory, token);
            MockHttpResponse r = http.as(clinician).postJson("/exports-recherche", "{\"imageId\":\"" + image
                    + "\",\"laboratoireId\":\"" + laboratory + "\",\"protocoleId\":\"" + protocol
                    + "\",\"attestationAucunIdentifiantIncruste\":true}");
            byte[] copy = http.as(researcher).get("/reception/" + json(r).getString("id") + "/copie").getOutput();
            verdict(officer, copy, "preuve_valide");
            assertEquals(token ? 200 : 404, http.as(clinician).postFile("/extractions-lien", copy).getStatus());
        }
    }

    // ---------------------------------------------------------------------------------------------- analyse d'une fuite

    private JsonObject analyze(String image, byte[] file) throws Exception {
        MockHttpResponse r = http.as(officer).postFile("/analyses?imageId=" + image, file);
        assertEquals(202, r.getStatus(), r.getContentAsString());
        JsonObject a = json(r);
        assertEquals("/api/analyses/" + a.getString("id"), String.valueOf(r.getOutputHeaders().getFirst("Location")));
        assertEquals(a, json(http.get("/analyses/" + a.getString("id"))));
        assertEquals("COPY_ANALYZED ANALYSIS:" + a.getString("id") + " SUCCESS", platform.trail(officer.tid()).getLast());
        return a;
    }

    private static void accused(JsonObject analysis, UUID expected) {
        assertEquals("attribue", analysis.getString("resultat"), analysis::toString);
        assertEquals(1, analysis.getJsonArray("accuses").size());
        JsonObject a = analysis.getJsonArray("accuses").getJsonObject(0);
        assertEquals(expected.toString(), a.getString("destinataireId"));
        assertTrue(a.getString("libelle").startsWith("D-"));
        assertTrue(a.getJsonNumber("score").doubleValue() > analysis.getJsonNumber("seuil").doubleValue());
        assertTrue(List.of("faible", "moyenne", "elevee").contains(a.getString("confiance")));
    }

    private static void nobody(JsonObject analysis, String outcome) {
        assertEquals(outcome, analysis.getString("resultat"), analysis::toString);
        assertTrue(analysis.getJsonArray("accuses").isEmpty());
        assertEquals("incertain".equals(outcome), analysis.containsKey("seuil"));
    }

    @Tag("SEC-D04")
    @Tag("BF08")
    @Test
    @DisplayName("CU08 : copie d'un destinataire parmi trois, même altérée ou après rotation de la clé → lui seul")
    void leak() throws Exception {
        String image = markable();
        emit(image);
        MedImagePrincipal second = platform.account(specialist.tid(), Roles.SPECIALISTE);
        UUID to2 = platform.recipient(clinician.tid(), second, true);
        Issued leaked = emit(image, to2, second);
        accused(analyze(image, leaked.file()), to2);
        int center = StoredDicom.parse(ORIGINAL).image().pixelCount() / 2 + partitions().cols() / 2;
        accused(analyze(image, flip(leaked.file(), center)), to2);

        // Nouvelle clé : le code du troisième destinataire dépend d'un autre kid ; l'ancienne copie reste attribuable.
        platform.admin(clinician.tid(), "key-new");
        MedImagePrincipal third = platform.account(specialist.tid(), Roles.SPECIALISTE);
        UUID to3 = platform.recipient(clinician.tid(), third, true);
        Issued recent = emit(image, to3, third);
        accused(analyze(image, recent.file()), to3);
        accused(analyze(image, leaked.file()), to2);
        String id = analyze(image, leaked.file()).getString("id");
        assertEquals(404, http.as(TestPlatform.principal(clinician.tid(), Roles.RESPONSABLE_SECURITE)).get("/analyses/" + id)
                .getStatus(), "rapport lisible par son demandeur seulement");
    }

    @Tag("RM09")
    @Test
    @DisplayName("RM09 : original, ou partition F greffée d'une autre copie → personne ; image jamais émise → impossible")
    void nobodyAccused() throws Exception {
        String image = markable();
        nobody(analyze(image, ORIGINAL), "impossible");
        Issued a = emit(image);
        nobody(analyze(image, ORIGINAL), "incertain");

        MedImagePrincipal second = platform.account(specialist.tid(), Roles.SPECIALISTE);
        UUID to2 = platform.recipient(clinician.tid(), second, true);
        byte[] b = emit(image, to2, second).file();
        // Blocs F de b dans a : la preuve W de a reste valide et désigne son destinataire, le code désigne l'autre.
        byte[] graft = a.file().clone();
        Partitions p = partitions();
        int from = at(b, 0); // un seul calcul : il relit tout le fichier
        int to = at(graft, 0);
        for (int block : p.fBlocks()) {
            for (int row = 0; row < EmbeddingProfile.BLOCK; row++) {
                int pixel = first(p, block) + row * p.cols();
                System.arraycopy(b, from + 2 * pixel, graft, to + 2 * pixel, 2 * EmbeddingProfile.BLOCK);
            }
        }
        verdict(officer, graft, "preuve_valide");
        nobody(analyze(image, graft), "incertain");
        accused(analyze(image, b), to2);
    }

    @Test
    @DisplayName("Image inconnue ou d'un autre établissement : 404 ; image absente : 400 ; fichier refusé : 422 ; original altéré : A6")
    void analysisRefusals() throws Exception {
        String image = markable();
        emit(image);
        MockHttpResponse unknown = http.as(officer).postFile("/analyses?imageId=" + UUID.randomUUID(), ORIGINAL);
        assertEquals(404, unknown.getStatus());
        MockHttpResponse foreign = http.as(TestPlatform.principal(specialist.tid(), Roles.RESPONSABLE_SECURITE))
                .postFile("/analyses?imageId=" + image, ORIGINAL);
        assertEquals(404, foreign.getStatus());
        assertEquals(unknown.getContentAsString(), foreign.getContentAsString());
        assertEquals(400, http.as(officer).postFile("/analyses", ORIGINAL).getStatus());
        assertEquals(422, http.postFile("/analyses?imageId=" + image, new byte[] {1, 2, 3}).getStatus());
        assertEquals("COPY_ANALYZED ANALYSIS:format FAILURE", platform.trail(officer.tid()).getLast());

        String file = platform.value("SELECT file_id FROM image WHERE id = ?", UUID.fromString(image));
        Path stored = platform.storedFiles().stream().filter(f -> f.toString().contains(file)).findFirst().orElseThrow();
        byte[] bytes = Files.readAllBytes(stored);
        bytes[bytes.length / 2] ^= 1;
        Files.write(stored, bytes);
        assertEquals(500, http.postFile("/analyses?imageId=" + image, ORIGINAL).getStatus());
        assertEquals("ALERT_RAISED A6 SUCCESS", platform.trail(officer.tid()).getLast());
    }
}
