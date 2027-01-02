package tn.medimagetrust.api.images;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.api.storage.StoredDicom;
import tn.medimagetrust.bench.Corpus;
import tn.medimagetrust.crypto.CryptoService;
import tn.medimagetrust.crypto.InMemoryKeyProvider;
import tn.medimagetrust.embedding.EmbeddingException;
import tn.medimagetrust.embedding.PipelineSupport;
import tn.medimagetrust.embedding.PixelImage;
import tn.medimagetrust.embedding.RoniDetector;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Temps ajouté à l'import par l'essai de marquage, et stabilité de sa conclusion. Hors de {@code mvn test} et de la CI :
 * {@code -Dgroups=perf}, avec {@code MEDIMAGE_CORPUS_DIR}. Rapport : {@code target/perf/essai.md}.
 */
@Tag("perf")
@DisplayName("Essai de marquage à l'import : durée et stabilité")
class MarkingTrialPerformanceTest {

    private static final int KID = 7;
    private static final List<String> REPORT = new ArrayList<>(List.of(
            "| Image | Dimensions | Zone seule (ancien import) | Zone et essai | Temps ajouté | Conclusion |", "|---|---|---|---|---|---|"));

    private static CryptoService crypto() {
        InMemoryKeyProvider keys = new InMemoryKeyProvider();
        keys.registerNewKek(KID);
        return new CryptoService(keys);
    }

    private static double median(int times, Runnable work) {
        double[] ms = new double[times];
        for (int i = 0; i < times; i++) {
            long start = System.nanoTime();
            work.run();
            ms[i] = (System.nanoTime() - start) / 1e6;
        }
        Arrays.sort(ms);
        return ms[times / 2];
    }

    private static String conclusion(PixelImage image, CryptoService crypto) {
        String reason = MarkingTrial.propose(image, crypto, KID).reason();
        return reason == null ? "marquable" : reason;
    }

    /** Médianes ; puis {@code keys} essais, chacun avec une autre clé, un autre destinataire et d'autres charges. */
    private static void measure(String name, PixelImage image, String expected, int times, int keys) {
        CryptoService crypto = crypto();
        double zone = median(times, () -> {
            try {
                RoniDetector.detect(image);
            } catch (EmbeddingException e) {
                // zone refusée : sa durée compte aussi
            }
        });
        double trial = median(times, () -> MarkingTrial.propose(image, crypto, KID));
        for (int i = 0; i < keys; i++) {
            assertEquals(expected, conclusion(image, crypto()), name + ", essai " + i);
        }
        String line = String.format(Locale.FRENCH, "| %s | %d × %d | %.0f ms | %.0f ms | %.0f ms | %s (%d essais sur %d) |", name,
                image.rows(), image.cols(), zone, trial, Math.max(0, trial - zone), expected, keys, keys);
        REPORT.add(line);
        System.out.println("[MESURE] " + line);
    }

    @Test
    void corpusAndLargestImage() throws Exception {
        PixelImage warm = PipelineSupport.normalImage();
        median(40, () -> MarkingTrial.propose(warm, crypto(), KID));
        for (Corpus.Image file : Corpus.all()) {
            String expected = file.markable() ? "marquable"
                    : List.of("GUARD_VIOLATION", "TOO_FEW_RONI_BLOCKS").contains(file.status()) ? "capacite_insuffisante" : MarkingTrial.IMPOSSIBLE;
            measure(file.name(), StoredDicom.parse(file.bytes()).image(), expected, 9, 50);
        }
        measure("fantôme de 36 millions de pixels", PipelineSupport.largestImage(), "marquable", 5, 3);
    }

    @AfterAll
    static void writeReport() throws Exception {
        Path out = Files.createDirectories(Path.of("target", "perf"));
        Files.writeString(out.resolve("essai.md"), String.join("\n", REPORT) + "\n", StandardCharsets.UTF_8);
    }
}
