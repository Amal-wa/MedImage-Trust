package tn.medimagetrust.api.checks;

import static org.junit.jupiter.api.Assertions.assertEquals;

import jakarta.json.Json;
import jakarta.json.JsonObject;
import java.io.StringReader;
import java.nio.file.Path;
import java.time.Clock;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import org.jboss.resteasy.mock.MockHttpResponse;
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
import tn.medimagetrust.bench.Corpus;
import tn.medimagetrust.bench.ObjectiveReport;
import tn.medimagetrust.common.security.MedImagePrincipal;
import tn.medimagetrust.common.security.Roles;
import tn.medimagetrust.embedding.PixelImage;

/**
 * Parcours de chaque image réelle par les ressources REST d'api, avec PostgreSQL et les fichiers chiffrés, sans WildFly :
 * import, aperçu, RONI, émission, réception, vérification, puis un pixel modifié.
 *
 * <p>Le rapport ne contient que le nom du fichier dans le manifeste et des états : ni pixel, ni aperçu, ni en-tête.</p>
 */
@Tag("objectifs")
@DisplayName("Images réelles du corpus : parcours complet par l'application")
class CorpusJourneyTest {
    private static final String NONE = "–";

    @TempDir
    Path dir;
    private ImageCalls http;
    private MedImagePrincipal clinician;
    private MedImagePrincipal specialist;
    private UUID recipient;
    private TestPlatform platform;

    /** Étapes d'une image, comparées à celles que son statut du manifeste annonce. */
    private record Journey(String imported, String roni, String emission, String reception, String verification, String changedPixel,
                           String finalState, String unmarked) {
        String cells() {
            return String.join(" | ", imported, roni, emission, reception, verification, changedPixel, finalState, unmarked);
        }

        static Journey expected(String status) {
            if (status.equals("marquable")) {
                return new Journey("roni_proposee", "validée", "emise", "conforme au registre", "preuve_valide", "roi_modifiee",
                        "marquable", NONE);
            }
            // Aucune zone suffisante, ou essai de marquage en échec : connu dès l'import, copie non marquée possible.
            boolean capacity = status.equals("GUARD_VIOLATION") || status.equals("TOO_FEW_RONI_BLOCKS");
            return new Journey("non_marquable", NONE, NONE, NONE, NONE, NONE,
                    capacity ? "capacite_insuffisante" : "marquage_impossible", "attestée : emise_degradee");
        }
    }

    @Test
    @Tag("BF02")
    @Tag("BF03")
    @Tag("BF06")
    @Tag("BF11")
    @Tag("BF12")
    @Tag("SEC-F03")
    @Tag("RM05")
    @DisplayName("26 images : chaque étape donne le résultat annoncé par le manifeste ; un pixel modifié est toujours vu")
    void everyImage() throws Exception {
        List<String> wrong = new ArrayList<>();
        StringBuilder rows = new StringBuilder("""
                | Image | Import | RONI | Émission | Réception | Vérification | Un pixel modifié | État final | Copie non marquée | Attendu |
                |---|---|---|---|---|---|---|---|---|---|
                """);
        List<Corpus.Image> images = Corpus.all();
        try (TestPlatform opened = new TestPlatform()) {
            platform = opened;
            platform.reset(dir);
            clinician = platform.account(platform.site(), Roles.CLINICIEN);
            specialist = platform.account(platform.site(), Roles.SPECIALISTE);
            recipient = platform.recipient(clinician.tid(), specialist, true);
            http = calls();
            for (Corpus.Image image : images) {
                Journey seen = play(image.bytes());
                boolean same = seen.equals(Journey.expected(image.status()));
                rows.append("| ").append(image.name()).append(" | ").append(seen.cells()).append(same ? " | oui |\n" : " | **NON** |\n");
                if (!same) {
                    wrong.add(image.name());
                }
            }
        }
        ObjectiveReport.write("images", "Images réelles du corpus, parcours par l'application", rows.toString());
        assertEquals(26, images.size());
        assertEquals(List.of(), wrong);
    }

    private ImageCalls calls() {
        ProcessingQueue queue = new ProcessingQueue(Runnable::run);
        Clock clock = Clock.systemUTC();
        var chain = platform.chain();
        return new ImageCalls(new ImageService(platform.api, platform.keks, platform.files(), queue, chain, clock), queue, chain)
                .with(new EmissionService(platform.api, platform.keks, platform.files(), queue, chain, clock),
                        new ReceptionService(platform.api, platform.keks, platform.files(), queue, chain, clock), queue)
                .with(new CopyCheckService(platform.api, platform.keks, platform.files(), chain, clock), queue, chain);
    }

    private Journey play(byte[] file) throws Exception {
        JsonObject image = json(http.as(clinician).post(file), 201);
        String id = image.getString("id");
        String imported = image.getString("etat");
        assertEquals(200, http.get("/images/" + id + "/apercu").getStatus(), "aperçu");
        if (!imported.equals("roni_proposee")) {
            return new Journey(imported, NONE, NONE, NONE, NONE, NONE, state(id), unmarked(id));
        }
        String roni = json(http.decide(id, "{\"decision\":\"valider\",\"aucunTexteIncruste\":true}"), 200).getString("etat")
                .equals("marquable") ? "validée" : "refusée";
        String emission = json(http.emit("{\"imageId\":\"" + id + "\",\"destinataireId\":\"" + recipient
                + "\",\"modeDegradeAccepte\":false}"), 202).getString("id");
        JsonObject followed = json(http.get("/emissions/" + emission), 200);
        String issued = followed.getString("etat");
        if (!issued.equals("emise")) {
            return new Journey(imported, roni, issued + " : " + followed.getString("motif", NONE), NONE, NONE, NONE, state(id), NONE);
        }
        byte[] copy = http.as(specialist).get("/reception/" + emission + "/copie").getOutput();
        String reception = HexFormat.of().formatHex(StoredDicom.sha256(copy)).equals(platform.value(
                "SELECT encode(copy_sha256, 'hex') FROM emission WHERE id = ?", UUID.fromString(emission)))
                ? "conforme au registre" : "différente du registre";
        String verification = verify(copy);
        return new Journey(imported, roni, issued, reception, verification, verify(changed(copy)), state(id), NONE);
    }

    /** Refusée sans l'attestation, puis émise avec elle. */
    private String unmarked(String id) throws Exception {
        String body = "{\"imageId\":\"" + id + "\",\"destinataireId\":\"" + recipient + "\",\"modeDegradeAccepte\":true";
        assertEquals("urn:medimage:problem:attestation-required", json(http.as(clinician).emit(body + "}"), 409).getString("type"));
        String emission = json(http.emit(body + ",\"attestationAucunTexteVisible\":true}"), 202).getString("id");
        return "attestée : " + json(http.get("/emissions/" + emission), 200).getString("etat");
    }

    private String state(String id) throws Exception {
        JsonObject image = json(http.as(clinician).get("/images/" + id), 200);
        return image.getString("motifNonMarquable", image.getString("etat"));
    }

    private String verify(byte[] copy) throws Exception {
        return json(http.as(specialist).postFile("/verifications", copy), 202).getString("motif");
    }

    /** Bit de poids faible du pixel central inversé ; les pixels, sur 2 octets, finissent le fichier. */
    private static byte[] changed(byte[] copy) {
        PixelImage image = StoredDicom.parse(copy).image();
        int center = image.pixelCount() / 2 + image.cols() / 2;
        byte[] out = copy.clone();
        out[copy.length - 2 * image.pixelCount() + 2 * center] ^= 1;
        return out;
    }

    private static JsonObject json(MockHttpResponse r, int status) throws Exception {
        assertEquals(status, r.getStatus());
        return Json.createReader(new StringReader(r.getContentAsString())).readObject();
    }
}
