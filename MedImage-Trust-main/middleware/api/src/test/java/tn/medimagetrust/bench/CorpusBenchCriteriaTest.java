package tn.medimagetrust.bench;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.function.Consumer;
import org.dcm4che3.data.Attributes;
import org.dcm4che3.data.Tag;
import org.dcm4che3.data.UID;
import org.dcm4che3.data.VR;
import org.dcm4che3.io.DicomOutputStream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tn.medimagetrust.embedding.Phantoms;
import tn.medimagetrust.embedding.PixelImage;
import tn.medimagetrust.fingerprint.FingerprintEmbedder;
import tn.medimagetrust.fingerprint.FingerprintService;
import tn.medimagetrust.fingerprint.HmacSha256Prf;
import tn.medimagetrust.fingerprint.Prf;
import tn.medimagetrust.fingerprint.TardosCodeGenerator;

/**
 * Test du code de sortie de la section « Corpus réel » (prompt 10b) : chaque critère bloquant violé (1 à 5) donne le
 * code 1 et une ligne {@code ::error::} qui le nomme ; le critère 6 ne produit qu'un {@code ::warning::}. Sur le modèle
 * de {@link AttackBenchCriteriaTest} : sections construites à la main, puis exécution réelle sur un corpus temporaire.
 */
@org.junit.jupiter.api.Tag("SEC-D04")
@DisplayName("Banc « Corpus réel » : les critères 1 à 5 bloquent, le critère 6 est rapporté")
class CorpusBenchCriteriaTest {

    // ---------------------------------------------------------------------------------------------- sections synthétiques

    private static AttackBench.PhantomResult passing(String name) {
        AttackBench.PhantomResult r = new AttackBench.PhantomResult(name);
        r.marked = 5;
        r.psnrMin = 61.0;
        r.unmarkedAnalyses = 5;
        for (AttackBench.Scenario sc : r.scenarios.values()) {
            sc.analyses = 5;
            sc.trueAccused = 5;
            sc.bitsOk = 900;
            sc.bitsTotal = 1000;
        }
        return r;
    }

    /**
     * Un CT marquable (altération éventuelle), un MR marquable conforme et une MG non marquable conforme (limite
     * documentée).
     */
    private static CorpusBench.Section section(Consumer<AttackBench.PhantomResult> alterCt, String ctStatus,
                                               int maskUnstable) {
        AttackBench.PhantomResult ct = passing("ct.dcm");
        alterCt.accept(ct);
        List<CorpusBench.FileResult> files = new ArrayList<>();
        files.add(new CorpusBench.FileResult("ct.dcm", "CT", 12, 12, ct, ctStatus, CorpusBench.MARKABLE));
        // Second CT marquable : le critère 6 reste tenu quand le premier est altéré.
        files.add(new CorpusBench.FileResult("ct-2.dcm", "CT", 12, 12, passing("ct-2.dcm"), CorpusBench.MARKABLE,
                CorpusBench.MARKABLE));
        files.add(new CorpusBench.FileResult("mr.dcm", "MR", 12, 8, passing("mr.dcm"), CorpusBench.MARKABLE,
                CorpusBench.MARKABLE));
        files.add(new CorpusBench.FileResult("mg.dcm", "MG", 16, 16, null, "EMBEDDING_RANGE_UNSUPPORTED",
                "EMBEDDING_RANGE_UNSUPPORTED"));
        return new CorpusBench.Section(5, files, 10, maskUnstable);
    }

    private static String log(CorpusBench.Section s, int[] code) {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (PrintStream out = new PrintStream(bytes, true, StandardCharsets.UTF_8)) {
            code[0] = CorpusBench.exitCode(s, out);
        }
        return bytes.toString(StandardCharsets.UTF_8);
    }

    private static void assertOnlyCriterionFails(CorpusBench.Section s, int criterion) {
        int[] code = new int[1];
        String log = log(s, code);
        assertEquals(1, code[0], log);
        assertTrue(log.contains("::error::Corpus réel, critère " + criterion + " ("), log);
        for (int other = 1; other <= 6; other++) {
            if (other != criterion) assertFalse(log.contains("critère " + other + " ("), log);
        }
        assertTrue(CorpusBench.markdown(java.util.Optional.of(s)).contains("| " + criterion + " | "));
    }

    @Test
    @DisplayName("Témoin : critères 1 à 6 tenus → code 0 ; limite de la MG en avertissement seulement")
    void passingSectionExitsZero() {
        int[] code = new int[1];
        String log = log(section(r -> { }, CorpusBench.MARKABLE, 0), code);
        assertEquals(0, code[0], log);
        assertFalse(log.contains("::error::"), log);
        assertTrue(log.contains("::warning::Corpus réel, " + CorpusBench.MG_LIMIT), log);
    }

    @Test
    @DisplayName("Critère 6 : aucune série marquable en MR → code 1, le critère 6 est nommé")
    void criterion6() {
        List<CorpusBench.FileResult> files = new ArrayList<>();
        files.add(new CorpusBench.FileResult("ct.dcm", "CT", 12, 12, passing("ct.dcm"), CorpusBench.MARKABLE,
                CorpusBench.MARKABLE));
        files.add(new CorpusBench.FileResult("mr.dcm", "MR", 12, 8, null, "GUARD_VIOLATION", "GUARD_VIOLATION"));
        assertOnlyCriterionFails(new CorpusBench.Section(5, files, 5, 0), 6);
    }

    @Test
    @DisplayName("Critère 1 : statut constaté différent du statut attendu → code 1")
    void criterion1() {
        assertOnlyCriterionFails(section(r -> { }, "GUARD_VIOLATION", 0), 1);
    }

    @Test
    @DisplayName("Critère 2 : vrai destinataire accusé dans 4 copies sur 5 après redimensionnement → code 1")
    void criterion2() {
        assertOnlyCriterionFails(section(r -> r.scenarios.get("redimensionnement 75 %").trueAccused = 4,
                CorpusBench.MARKABLE, 0), 2);
    }

    @Test
    @DisplayName("Critère 3 : un innocent accusé (20 %), ou l'image non marquée accusée → code 1")
    void criterion3() {
        assertOnlyCriterionFails(section(r -> r.scenarios.get("JPEG Q75").innocentAccusedCopies = 1,
                CorpusBench.MARKABLE, 0), 3);
        assertOnlyCriterionFails(section(r -> r.unmarkedAccusations = 1, CorpusBench.MARKABLE, 0), 3);
    }

    @Test
    @DisplayName("Critère 4 : PSNR minimal de 39,9 dB → code 1")
    void criterion4() {
        assertOnlyCriterionFails(section(r -> r.psnrMin = 39.9, CorpusBench.MARKABLE, 0), 4);
    }

    @Test
    @DisplayName("Critère 5 : un refus MASK_UNSTABLE → code 1")
    void criterion5() {
        assertOnlyCriterionFails(section(r -> { }, CorpusBench.MARKABLE, 1), 5);
    }

    @Test
    @DisplayName("Corpus : JPEG à fenêtre fixe en échec (attribution, faux positifs) → code 0, rapporté avec les mêmes colonnes")
    void fixedWindowJpegDoesNotBlock() {
        CorpusBench.Section s = section(r -> {
            AttackBench.Scenario fixed = r.scenarios.get(AttackBench.JPEG_FIXED);
            fixed.trueAccused = 0;
            fixed.innocentAccusedCopies = 3;
        }, CorpusBench.MARKABLE, 0);
        int[] code = new int[1];
        String log = log(s, code);
        assertEquals(0, code[0], log);
        assertFalse(log.contains("::error::"), log);
        String report = CorpusBench.markdown(java.util.Optional.of(s));
        assertTrue(report.contains("| ct.dcm | CT | 12 | 12 | 5 (0) | " + AttackBench.JPEG_FIXED + " |"), report);
    }

    @Test
    @DisplayName("Statut d'une émission : marquable, code de refus, ou mixte")
    void statusOfAnEmission() {
        AttackBench.PhantomResult r = passing("x");
        assertEquals(CorpusBench.MARKABLE, CorpusBench.status(r));
        r.refused = 1;
        r.refusals.add("FINAL_CHECK_FAILED:MASK_UNSTABLE");
        assertTrue(CorpusBench.status(r).startsWith("mixte"));
        r.marked = 0;
        assertEquals("FINAL_CHECK_FAILED:MASK_UNSTABLE", CorpusBench.status(r));
    }

    // ---------------------------------------------------------------------------------------------- exécution réelle

    private static void writePhantom(Path file, String modality) throws IOException {
        PixelImage img = Phantoms.build(Phantoms.normalSpec(), AttackBench.TEST_SEED_BENCH).image();
        byte[] px = new byte[img.pixelCount() * 2];
        for (int i = 0; i < img.pixelCount(); i++) {
            px[2 * i] = (byte) img.pixel(i);
            px[2 * i + 1] = (byte) (img.pixel(i) >> 8);
        }
        Attributes ds = new Attributes();
        ds.setString(Tag.SOPClassUID, VR.UI, UID.CTImageStorage);
        ds.setString(Tag.SOPInstanceUID, VR.UI, "2.25.10");
        ds.setString(Tag.Modality, VR.CS, modality);
        ds.setInt(Tag.SamplesPerPixel, VR.US, 1);
        ds.setString(Tag.PhotometricInterpretation, VR.CS, "MONOCHROME2");
        ds.setInt(Tag.Rows, VR.US, img.rows());
        ds.setInt(Tag.Columns, VR.US, img.cols());
        ds.setInt(Tag.BitsAllocated, VR.US, 16);
        ds.setInt(Tag.BitsStored, VR.US, 12);
        ds.setInt(Tag.HighBit, VR.US, 11);
        ds.setInt(Tag.PixelRepresentation, VR.US, 0);
        ds.setBytes(Tag.PixelData, VR.OW, px);
        Attributes fmi = ds.createFileMetaInformation(UID.ExplicitVRLittleEndian);
        try (OutputStream os = Files.newOutputStream(file);
             DicomOutputStream dos = new DicomOutputStream(os, UID.ExplicitVRLittleEndian)) {
            dos.writeDataset(fmi, ds);
        }
    }

    private static int runOn(Path dir, String expectedStatus, StringBuilder log) throws IOException {
        // Un CT et un MR (même fantôme) : le critère 6 exige une série marquable dans chacune des deux modalités.
        writePhantom(dir.resolve("fantome-01.dcm"), "CT");
        writePhantom(dir.resolve("fantome-02.dcm"), "MR");
        Path manifest = dir.resolve("CORPUS.md");
        Files.writeString(manifest, "| Fichier | a | b | c | d | e | f | g | Statut attendu |\n|---|---|---|---|---|---|---|---|---|\n"
                + "| fantome-01.dcm | test | test | 2.25.1 | 2.25.10 | test | " + "0".repeat(64) + " | 1/1 | "
                + expectedStatus + " |\n"
                + "| fantome-02.dcm | test | test | 2.25.2 | 2.25.11 | test | " + "0".repeat(64) + " | 1/1 | "
                + CorpusBench.MARKABLE + " |\n", StandardCharsets.UTF_8);
        byte[] key = new byte[32];
        new Random(AttackBench.TEST_SEED_BENCH).nextBytes(key);
        Prf prf = new HmacSha256Prf(key);
        List<String> recipients = new ArrayList<>();
        for (int i = 0; i < AttackBench.RECIPIENTS; i++) recipients.add("recipient-" + i);
        CorpusBench.Section s = CorpusBench.run(manifest, dir, 2, new FingerprintService(prf),
                new FingerprintEmbedder(prf), new TardosCodeGenerator(prf), recipients);
        int[] code = new int[1];
        log.append(log(s, code));
        return code[0];
    }

    @Test
    @DisplayName("Exécution réelle, statut attendu conforme : code 0")
    void realRunWithExpectedStatusPasses(@TempDir Path dir) throws IOException {
        StringBuilder log = new StringBuilder();
        assertEquals(0, runOn(dir, CorpusBench.MARKABLE, log), log.toString());
        assertFalse(log.toString().contains("::error::"), log.toString());
    }

    @Test
    @DisplayName("Exécution réelle, statut attendu faux : code 1, le critère 1 est nommé")
    void realRunWithWrongStatusFails(@TempDir Path dir) throws IOException {
        StringBuilder log = new StringBuilder();
        assertEquals(1, runOn(dir, "GUARD_VIOLATION", log));
        assertTrue(log.toString().contains("::error::Corpus réel, critère 1 (statut attendu)"), log.toString());
    }
}
