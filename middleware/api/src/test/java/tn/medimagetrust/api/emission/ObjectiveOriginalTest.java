package tn.medimagetrust.api.emission;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import jakarta.json.Json;
import jakarta.json.JsonObject;
import java.io.StringReader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.Set;
import java.util.UUID;
import org.jboss.resteasy.mock.MockHttpResponse;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.medimagetrust.api.TestPlatform;
import tn.medimagetrust.api.images.ImageService;
import tn.medimagetrust.api.jobs.ProcessingQueue;
import tn.medimagetrust.api.keys.TenantKeyProvider;
import tn.medimagetrust.api.rest.ImageCalls;
import tn.medimagetrust.api.storage.StoredDicom;
import tn.medimagetrust.bench.ObjectiveReport;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.crypto.CryptoService;
import tn.medimagetrust.dicom.DicomPipelineSupport;
import tn.medimagetrust.embedding.PipelineSupport;

/** Banc des objectifs : O2, sur PostgreSQL et de vrais fichiers chiffrés. */
@Tag("objectifs")
@DisplayName("Objectif O2 : original intact")
class ObjectiveOriginalTest {
    private static final int EMISSIONS = 100;

    @TempDir
    Path dir;

    @Test
    @Tag("O2")
    @Tag("SEC05")
    @Tag("SEC06")
    @Tag("SEC-M06")
    @DisplayName("100 émissions de la même image : SHA-256 de l'original identique, 100 lignes, 100 événements, 100 identifiants")
    void hundredEmissions() throws Exception {
        try (TestPlatform platform = new TestPlatform()) {
            platform.reset(dir);
            MedImagePrincipal clinician = platform.account(platform.site(), Roles.CLINICIEN);
            MedImagePrincipal specialist = platform.account(platform.site(), Roles.SPECIALISTE);
            UUID recipient = platform.recipient(clinician.tid(), specialist, true);
            ProcessingQueue queue = new ProcessingQueue(Runnable::run);
            Clock clock = Clock.systemUTC();
            var chain = platform.chain();
            ImageCalls http = new ImageCalls(new ImageService(platform.api, platform.keks, platform.files(), queue, chain, clock),
                    queue, chain)
                    .with(new EmissionService(platform.api, platform.keks, platform.files(), queue, chain, clock),
                            new ReceptionService(platform.api, platform.keks, platform.files(), queue, chain, clock), queue);

            byte[] original = DicomPipelineSupport.fichier(PipelineSupport.normalImage());
            byte[] sha256 = StoredDicom.sha256(original);
            String image = json(http.as(clinician).post(original)).getString("id");
            http.decide(image, "{\"decision\":\"valider\",\"aucunTexteIncruste\":true}");
            Path stored = platform.storedFiles().getFirst();
            byte[] before = Files.readAllBytes(stored);

            Set<String> uids = new HashSet<>();
            int issued = 0;
            for (int i = 0; i < EMISSIONS; i++) {
                String id = json(http.as(clinician).emit("{\"imageId\":\"" + image + "\",\"destinataireId\":\"" + recipient
                        + "\",\"modeDegradeAccepte\":false}")).getString("id");
                issued += "emise".equals(json(http.get("/emissions/" + id)).getString("etat")) ? 1 : 0;
                uids.add(StoredDicom.parse(http.as(specialist).get("/reception/" + id + "/copie").getOutput()).sopInstanceUid());
            }

            UUID key = UUID.fromString(image);
            byte[] after = StoredDicom.bytes(platform.files(),
                    new CryptoService(new TenantKeyProvider(platform.api, clinician.tid(), platform.keks)),
                    Integer.parseInt(platform.value("SELECT kek_kid FROM image WHERE id = ?", key)),
                    UUID.fromString(platform.value("SELECT file_id FROM image WHERE id = ?", key)), sha256);
            String rows = platform.value("SELECT count(*) FROM emission WHERE image_id = ?", key);
            long events = platform.trail(clinician.tid()).stream().filter(e -> e.startsWith("COPY_ISSUED ")).count();

            ObjectiveReport.write("O2", "O2 : original inchangé", """
                    | Mesure | Résultat |
                    |---|---|
                    | Émissions réussies | %s |
                    | SHA-256 de l'original déchiffré, avant et après | %s |
                    | Lignes au registre, événements au journal | %s, %d |
                    | Identifiants de copie distincts | %d |
                    """.formatted(ObjectiveReport.rate(issued, EMISSIONS),
                    java.util.Arrays.equals(sha256, StoredDicom.sha256(after)) ? "identique" : "DIFFÉRENT", rows, events, uids.size()));
            assertEquals(EMISSIONS, issued);
            assertEquals(HexFormat.of().formatHex(sha256), HexFormat.of().formatHex(StoredDicom.sha256(after)));
            assertArrayEquals(before, Files.readAllBytes(stored), "fichier chiffré jamais réécrit");
            assertEquals(Integer.toString(EMISSIONS), rows);
            assertEquals(EMISSIONS, events);
            assertEquals(EMISSIONS, uids.size());
            assertFalse(uids.contains(StoredDicom.parse(original).sopInstanceUid()));
        }
    }

    private static JsonObject json(MockHttpResponse r) throws Exception {
        return Json.createReader(new StringReader(r.getContentAsString())).readObject();
    }
}
