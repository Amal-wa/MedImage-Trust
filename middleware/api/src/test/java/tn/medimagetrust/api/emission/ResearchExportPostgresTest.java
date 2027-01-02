package tn.medimagetrust.api.emission;

import java.io.StringReader;
import java.nio.file.Path;
import java.time.Clock;
import java.util.ArrayDeque;
import java.util.List;
import java.util.Queue;
import java.util.UUID;
import java.util.concurrent.Executor;

import jakarta.json.Json;
import jakarta.json.JsonObject;
import org.dcm4che3.data.Tag;
import org.jboss.resteasy.mock.MockHttpResponse;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import tn.medimagetrust.api.TestPlatform;
import tn.medimagetrust.api.data.PostgresKeyRegistry;
import tn.medimagetrust.api.images.ImageService;
import tn.medimagetrust.api.jobs.ProcessingQueue;
import tn.medimagetrust.api.keys.TenantKeyProvider;
import tn.medimagetrust.api.rest.ImageCalls;
import tn.medimagetrust.api.storage.StoredDicom;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.crypto.CryptoService;
import tn.medimagetrust.dicom.DicomImage;
import tn.medimagetrust.dicom.DicomPipelineSupport;
import tn.medimagetrust.dicom.ResearchHeader;
import tn.medimagetrust.embedding.Photometric;
import tn.medimagetrust.embedding.PipelineSupport;
import tn.medimagetrust.embedding.PixelImage;
import tn.medimagetrust.watermark.FlowType;
import tn.medimagetrust.watermark.VerificationResult;
import tn.medimagetrust.watermark.WatermarkService;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/** Export de recherche (CU04) par l'API, sur PostgreSQL, jusqu'au téléchargement par le chercheur. */
@org.junit.jupiter.api.Tag("postgres")
@DisplayName("Export de recherche : habilitation, protocole, attestation, en-tête nettoyé")
class ResearchExportPostgresTest {

    private static TestPlatform platform;

    @TempDir
    Path dir;
    private MedImagePrincipal clinician;
    private MedImagePrincipal researcher;
    private UUID laboratory;
    private UUID protocol;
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
        researcher = platform.account(platform.site(), Roles.CHERCHEUR);
        laboratory = platform.recipient(clinician.tid(), researcher, true, "recherche");
        protocol = platform.protocol(clinician.tid(), laboratory, true);
        platform.capability(clinician, "export_recherche", true);
        http = calls(Runnable::run);
    }

    private static ImageCalls calls(Executor pool) {
        ProcessingQueue direct = new ProcessingQueue(Runnable::run);
        ProcessingQueue queue = new ProcessingQueue(pool);
        Clock clock = Clock.systemUTC();
        var chain = platform.chain();
        return new ImageCalls(new ImageService(platform.api, platform.keks, platform.files(), direct, chain, clock),
                direct, chain)
                .with(new EmissionService(platform.api, platform.keks, platform.files(), queue, chain, clock),
                        new ReceptionService(platform.api, platform.keks, platform.files(), queue, chain, clock), queue);
    }

    private static JsonObject json(MockHttpResponse r) throws Exception {
        return Json.createReader(new StringReader(r.getContentAsString())).readObject();
    }

    private static String demand(String image, UUID laboratory, UUID protocol) {
        return "{\"imageId\":\"" + image + "\",\"laboratoireId\":\"" + laboratory + "\",\"protocoleId\":\"" + protocol
                + "\",\"attestationAucunIdentifiantIncruste\":true}";
    }

    private String markable() throws Exception {
        String id = json(http.as(clinician).post(DicomPipelineSupport.fichierNomme(PipelineSupport.normalImage(),
                "NOMSYNTHETIQUE", "DESCRIPTION-X"))).getString("id");
        assertEquals("marquable", json(http.decide(id, "{\"decision\":\"valider\",\"aucunTexteIncruste\":true}"))
                .getString("etat"));
        return id;
    }

    private MockHttpResponse export(String body) {
        return http.as(clinician).postJson("/exports-recherche", body);
    }

    private JsonObject accepted(String body) throws Exception {
        MockHttpResponse r = export(body);
        assertEquals(202, r.getStatus(), r.getContentAsString());
        return json(http.get("/emissions/" + json(r).getString("id")));
    }

    private byte[] received(String id) {
        MockHttpResponse r = http.as(researcher).get("/reception/" + id + "/copie");
        assertEquals(200, r.getStatus());
        return r.getOutput();
    }

    @org.junit.jupiter.api.Tag("SEC-D06")
    @org.junit.jupiter.api.Tag("BF04")
    @Test
    @DisplayName("CU04, P2 : copie marquée « recherche », sans identifiant, jeton S selon le protocole, attestation au registre")
    void export() throws Exception {
        String image = markable();
        JsonObject emission = accepted(demand(image, laboratory, protocol));
        String id = emission.getString("id");
        assertEquals("emise", emission.getString("etat"));
        assertEquals("recherche", emission.getString("flux"));
        byte[] copy = received(id);
        String raw = new String(copy, java.nio.charset.StandardCharsets.ISO_8859_1);
        assertFalse(raw.contains("NOMSYNTHETIQUE") || raw.contains("DESCRIPTION-X") || raw.contains("FANTOME"));
        DicomImage read = StoredDicom.parse(copy);
        ResearchHeader.requireClean(read);
        VerificationResult verified = new WatermarkService(
                new CryptoService(new TenantKeyProvider(platform.api, researcher.tid(), platform.keks)),
                new PostgresKeyRegistry(platform.api, researcher.tid(), Clock.systemUTC()))
                .verifyCopy(read.image(), Integer.parseInt(platform.value("SELECT effective_bits FROM emission WHERE id = ?",
                        UUID.fromString(id))));
        assertTrue(verified.valid());
        assertEquals(FlowType.RESEARCH, verified.emission().orElseThrow().flow());
        String registry = "SELECT flow || '|' || burned_text_attested || '|' || (token_version > 0) || '|' "
                + "|| (protocol_id = ?) FROM emission WHERE id = ?";
        assertEquals("recherche|true|true|true", platform.value(registry, protocol, UUID.fromString(id)));
        assertEquals("RESEARCH_EXPORT EMISSION:" + id + ":atteste SUCCESS", platform.trail(clinician.tid()).getLast());

        // Protocole sans jeton de liaison : 64 octets aléatoires, version 0 au registre.
        UUID blind = platform.protocol(clinician.tid(), laboratory, false);
        String second = accepted(demand(image, laboratory, blind)).getString("id");
        assertEquals("recherche|true|false|true", platform.value(registry, blind, UUID.fromString(second)));

        // UID : constants dans un protocole, sans rapport d'un protocole à l'autre.
        String again = accepted(demand(image, laboratory, protocol)).getString("id");
        String study = DicomPipelineSupport.texte(copy, Tag.StudyInstanceUID);
        assertNotEquals("2.25.11", study);
        assertEquals(study, DicomPipelineSupport.texte(received(again), Tag.StudyInstanceUID));
        assertNotEquals(study, DicomPipelineSupport.texte(received(second), Tag.StudyInstanceUID));
    }

    @Test
    @DisplayName("SEC03 : sans habilitation, aucun protocole visible, et la réponse d'une image inexistante ; refus audité")
    void notEntitled() throws Exception {
        String image = markable();
        String list = http.get("/protocoles").getContentAsString();
        assertTrue(list.contains(protocol.toString()) && list.contains(laboratory.toString())
                && list.contains("\"jetonAutorise\":true"), list);
        MockHttpResponse unknown = export(demand(UUID.randomUUID().toString(), laboratory, protocol));
        assertEquals(404, unknown.getStatus());

        platform.capability(clinician, "export_recherche", false);
        assertEquals("[]", http.get("/protocoles").getContentAsString());
        MockHttpResponse r = export(demand(image, laboratory, protocol));
        assertEquals(404, r.getStatus());
        assertEquals(unknown.getContentAsString(), r.getContentAsString());
        assertEquals(2, platform.trail(clinician.tid()).stream().filter(e -> e.startsWith("RESEARCH_EXPORT_REFUSED "))
                .count());
        assertEquals("0", platform.value("SELECT count(*) FROM processing_job WHERE tenant_id = ?", clinician.tid()));
    }

    @Test
    @DisplayName("Protocole d'un autre laboratoire, inactif ou inconnu, laboratoire d'un autre flux ou injoignable : 404")
    void protocolRules() throws Exception {
        String image = markable();
        UUID otherLab = platform.recipient(clinician.tid(), platform.account(researcher.tid(), Roles.CHERCHEUR), true,
                "recherche");
        UUID clinical = platform.recipient(clinician.tid(), platform.account(researcher.tid(), Roles.SPECIALISTE), true);
        for (String bad : List.of(demand(image, otherLab, protocol), demand(image, clinical, protocol),
                demand(image, laboratory, UUID.randomUUID()))) {
            assertEquals(404, export(bad).getStatus());
        }
        platform.admin(clinician.tid(), "protocol-set", "--id", protocol.toString(), "--active", "off");
        assertEquals(404, export(demand(image, laboratory, protocol)).getStatus());
        assertEquals("[]", http.get("/protocoles").getContentAsString());
        platform.admin(clinician.tid(), "protocol-set", "--id", protocol.toString(), "--active", "on");
        platform.exchange(clinician.tid(), researcher.tid(), "recherche", false);
        assertEquals("[]", http.get("/protocoles").getContentAsString());
        assertEquals(404, export(demand(image, laboratory, protocol)).getStatus());
    }

    @org.junit.jupiter.api.Tag("SEC-D08")
    @org.junit.jupiter.api.Tag("SEC-M05")
    @Test
    @DisplayName("SEC-M05 : sans attestation, 422 ; demande mal formée, 400 ; image non marquable, 409 même en mode dégradé")
    void attestationAndState() throws Exception {
        String image = markable();
        String good = demand(image, laboratory, protocol);
        for (String bad : List.of(good.replace("true", "false"), good.replace("true", "\"true\""),
                good.replace(",\"attestationAucunIdentifiantIncruste\":true", ""))) {
            assertEquals(422, export(bad).getStatus(), bad);
        }
        for (String bad : List.of("", "{}", good.replace("}", ",\"x\":1}"), good.replace(image, "x"))) {
            assertEquals(400, export(bad).getStatus(), bad);
        }
        platform.admin(clinician.tid(), "policy", "--degraded", "on");
        platform.admin(clinician.tid(), "burned-in", "--active", "on");
        String burned = json(http.post(DicomPipelineSupport.annotationIncrustee(PipelineSupport.normalImage())))
                .getString("id");
        assertEquals(409, export(demand(burned, laboratory, protocol)).getStatus());
        // Texte incrusté signalé par une personne à la validation de la RONI : même refus.
        String reported = json(http.post(DicomPipelineSupport.fichierNomme(PipelineSupport.normalImage(), "A", "B")))
                .getString("id");
        assertEquals(200, http.decide(reported, "{\"decision\":\"refuser\",\"motif\":\"texte_incruste\"}").getStatus());
        assertEquals(409, export(demand(reported, laboratory, protocol)).getStatus());
        assertEquals("0", platform.value("SELECT count(*) FROM processing_job WHERE tenant_id = ?", clinician.tid()));
    }

    @org.junit.jupiter.api.Tag("RM05")
    @org.junit.jupiter.api.Tag("AC09")
    @Test
    @DisplayName("RM05 AC09 : image sans capacité suffisante, émission dégradée permise : export de recherche refusé, rien n'est créé")
    void notMarkableRefused() throws Exception {
        JsonObject small = json(http.as(clinician).post(DicomPipelineSupport.fichier(
                PixelImage.fromInts(64, 64, 12, Photometric.MONOCHROME2, new int[64 * 64], false, false))));
        assertEquals("non_marquable", small.getString("etat"));
        assertEquals("capacite_insuffisante", small.getString("motifNonMarquable"));
        String image = small.getString("id");
        String good = demand(image, laboratory, protocol);
        assertEquals(409, export(good).getStatus());
        // L'accord du flux clinique n'existe pas ici.
        assertEquals(400, export(good.replace("}", ",\"modeDegradeAccepte\":true}")).getStatus());
        assertTrue(platform.trail(clinician.tid()).getLast().startsWith("RESEARCH_EXPORT_REFUSED "), "refus journalisé");
        assertEquals("0", platform.value("SELECT count(*) FROM processing_job WHERE tenant_id = ?", clinician.tid()));
        assertEquals("{\"copies\":[]}", http.as(researcher).get("/reception").getContentAsString());
    }

    @Test
    @DisplayName("Protocole ou habilitation retirés pendant l'attente : export annulé, audité, aucun fichier gardé")
    void withdrawnWhileWaiting() throws Exception {
        String image = markable();
        Queue<Runnable> waiting = new ArrayDeque<>();
        http = calls(waiting::add);
        String first = accepted(demand(image, laboratory, protocol)).getString("id");
        String second = accepted(demand(image, laboratory, protocol)).getString("id");
        platform.admin(clinician.tid(), "protocol-set", "--id", protocol.toString(), "--active", "off");
        waiting.remove().run();
        platform.admin(clinician.tid(), "protocol-set", "--id", protocol.toString(), "--active", "on");
        platform.capability(clinician, "export_recherche", false);
        waiting.remove().run();
        for (String id : List.of(first, second)) {
            JsonObject status = json(http.as(clinician).get("/emissions/" + id));
            assertEquals("annulee", status.getString("etat"));
            assertEquals("protocole_non_autorise", status.getString("motif"));
            assertTrue(platform.trail(clinician.tid()).stream()
                    .anyMatch(e -> e.startsWith("RESEARCH_EXPORT_REFUSED ") && e.contains(id)));
        }
        assertEquals(1, platform.storedFiles().size());
        assertTrue(platform.trail(researcher.tid()).isEmpty());
    }
}
