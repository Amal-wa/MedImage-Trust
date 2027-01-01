package tn.medimagetrust.embedding;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.dicom.DicomAuditSink;
import tn.medimagetrust.dicom.DicomImage;
import tn.medimagetrust.dicom.DicomReader;

/**
 * Coût du vérificateur (SEC-F04 : 30 s par traitement), exclu par défaut ({@code -Dgroups=perf}) : temps de la
 * recherche du masque (9 seuils × 32 coupes) sur un fantôme de 36 Mpx et sur les fichiers du corpus (si
 * {@code MEDIMAGE_CORPUS_DIR} est défini). Cas le plus défavorable : un masque qui n'est parmi aucun candidat, donc les
 * 288 combinaisons essayées. Rapport dans {@code target/perf/verifier.md}.
 */
@Tag("perf")
class VerifierPerformanceTest {
    private static final Pattern ROW = Pattern.compile("^\\| ([a-z0-9-]+\\.dcm) \\|", Pattern.MULTILINE);
    private static final List<String> REPORT = new ArrayList<>();
    /** Seuil au-delà duquel l'optimisation est demandée (prompt 12). */
    static final double TARGET_SECONDS = 10.0;

    record Timing(String name, double detect, double containWorst, double candidatesAll, int distinct) {}

    static Timing measure(String name, PixelImage img) {
        int effectiveBits = img.effectiveBits();
        long t0 = System.nanoTime();
        RoniProfile p;
        try {
            p = RoniDetector.detect(img);
        } catch (EmbeddingException e) {
            p = RoniDetector.compute(img, RoniDetector.otsuThreshold(img));
        }
        long t1 = System.nanoTime();
        RoniProfile impossible = new RoniProfile(img.rows(), img.cols(), p.threshold(), p.polarity(), new int[] {0});
        boolean found = RoniDetector.candidatesContain(img, impossible, effectiveBits);
        long t2 = System.nanoTime();
        int distinct = RoniDetector.candidates(img, effectiveBits).size();
        long t3 = System.nanoTime();
        assertTrue(!found, "masque impossible trouvé");
        Timing t = new Timing(name, (t1 - t0) / 1e9, (t2 - t1) / 1e9, (t3 - t2) / 1e9, distinct);
        String line = String.format(Locale.ROOT, "| %s | %d × %d | %d | %.2f s | %.2f s | %.2f s | %d |", name,
                img.rows(), img.cols(), effectiveBits, t.detect(), t.containWorst(), t.candidatesAll(), t.distinct());
        REPORT.add(line);
        System.out.println("[MESURE] " + line);
        return t;
    }

    @Test
    void phantom36Mpx() {
        PixelImage img = Phantoms.build(new Phantoms.Spec(6000, 6000, 12, Photometric.MONOCHROME2, 200, 40, 2000, 200,
                3000, 3000, 1750, 2200), 0x50455246L).image();
        // Préchauffage du JIT sur une petite image, pour ne mesurer que l'algorithme.
        measure("préchauffage 512 × 512", Phantoms.normal().image());
        Timing t = measure("fantôme 36 Mpx", img);
        assertTrue(t.containWorst() < 30.0 && t.candidatesAll() < 30.0, "recherche au-delà de 30 s (SEC-F04)");
    }

    @Test
    void corpusFiles() throws Exception {
        String dirName = System.getenv("MEDIMAGE_CORPUS_DIR");
        Assumptions.assumeTrue(dirName != null && !dirName.isBlank(), "MEDIMAGE_CORPUS_DIR absent : corpus ignoré");
        String manifest = Files.readString(Path.of("..", "..", "docs", "CORPUS.md"), StandardCharsets.UTF_8);
        Matcher m = ROW.matcher(manifest);
        while (m.find()) {
            byte[] bytes = Files.readAllBytes(Path.of(dirName).resolve(m.group(1)));
            DicomImage d = new DicomReader(DicomAuditSink.NONE).read(new ByteArrayInputStream(bytes), bytes.length);
            Timing t = measure(m.group(1), d.image());
            assertTrue(t.containWorst() < 30.0, "recherche au-delà de 30 s (SEC-F04)");
        }
    }

    @AfterAll
    static void writeReport() throws Exception {
        Path out = Path.of("target", "perf");
        Files.createDirectories(out);
        List<String> lines = new ArrayList<>();
        lines.add("| Image | Dimensions | B_eff | detect | candidatesContain, 288 essais (pire cas) | candidates complet | "
                + "masques distincts |");
        lines.add("|---|---|---|---|---|---|---|");
        lines.addAll(REPORT);
        Files.writeString(out.resolve("verifier.md"), String.join("\n", lines) + "\n", StandardCharsets.UTF_8);
    }
}
