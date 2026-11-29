package tn.medimagetrust.embedding;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.stream.Stream;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.TestFactory;
import tn.medimagetrust.dicom.DicomAuditSink;
import tn.medimagetrust.dicom.DicomImage;
import tn.medimagetrust.dicom.DicomReader;

/**
 * SEC-M01 sur le corpus réel : pour chaque fichier dont le statut attendu est « marquable » (docs/CORPUS.md),
 * 20 marquages aléatoires à graine fixe ; le masque recalculé sur la copie avec le seuil et la coupe de l'original est
 * identique dans 100 % des cas, et il figure parmi les candidats du vérificateur.
 */
@Tag("corpus")
@Tag("SEC-M01")
class MaskStabilityCorpusTest {
    private static final long TEST_SEED_CORPUS_MASK = 0x4D534B43L;
    private static final int MARKINGS = 20;

    static List<String> markableFiles() throws Exception {
        List<String> out = new ArrayList<>();
        for (String line : Files.readAllLines(Path.of("..", "..", "docs", "CORPUS.md"), StandardCharsets.UTF_8)) {
            if (!line.startsWith("| ") || !line.contains(".dcm |")) continue;
            String[] cols = line.split("\\|", -1);
            if (cols.length >= 11 && cols[9].trim().equals("marquable")) out.add(cols[1].trim());
        }
        return out;
    }

    @TestFactory
    Stream<DynamicTest> maskIsIdenticalOnEveryMarkableFile() throws Exception {
        String dirName = System.getenv("MEDIMAGE_CORPUS_DIR");
        Assumptions.assumeTrue(dirName != null && !dirName.isBlank(), "MEDIMAGE_CORPUS_DIR absent");
        Path dir = Path.of(dirName);
        List<String> files = markableFiles();
        assertTrue(!files.isEmpty(), "aucun fichier marquable au manifeste");
        return files.stream().map(f -> DynamicTest.dynamicTest(f, () -> {
            byte[] bytes = Files.readAllBytes(dir.resolve(f));
            DicomImage d = new DicomReader(DicomAuditSink.NONE).read(new ByteArrayInputStream(bytes), bytes.length);
            Random rnd = new Random(TEST_SEED_CORPUS_MASK ^ f.hashCode());
            int identical = 0;
            for (int i = 0; i < MARKINGS; i++) {
                Markings.Marking m = Markings.markRandom(d.image(), rnd);
                RoniProfile p = m.profile();
                int registry = m.result().effectiveBits(); // B_eff du registre, jamais recalculée sur la copie
                if (RoniDetector.profileAt(m.marked(), p.threshold(), p.cutIndex(), registry).sameMask(p)
                        && RoniDetector.candidatesContain(m.marked(), p, registry)) {
                    identical++;
                }
            }
            System.out.println("[MESURE] " + f + " : masque identique " + identical + " / " + MARKINGS);
            assertEquals(MARKINGS, identical);
        }));
    }
}
