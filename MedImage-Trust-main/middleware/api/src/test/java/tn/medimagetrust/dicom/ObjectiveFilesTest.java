package tn.medimagetrust.dicom;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.util.List;
import java.util.Random;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.bench.Corpus;
import tn.medimagetrust.bench.ObjectiveReport;

/** Banc des objectifs : O1, et les effectifs d'AC01. */
@Tag("objectifs")
@DisplayName("Objectif O1 : fichiers contrôlés avant tout traitement")
class ObjectiveFilesTest {
    private static final long TEST_SEED_FILES = 0x4F31L;
    private static final int MUTATIONS = 200;
    private static final long LIMIT_MS = 30_000;

    @Test
    @Tag("O1")
    @Tag("SEC-D02")
    @DisplayName("30 fichiers piégés au moins, tous rejetés ; 20 images valides au moins, toutes lues ; 200 mutations sous 30 s")
    void files() throws Exception {
        DicomReader reader = new DicomReader(DicomAuditSink.NONE);
        List<DicomTrapTest.Trap> traps = DicomTrapTest.traps().toList();
        int rejected = 0;
        for (DicomTrapTest.Trap trap : traps) {
            byte[] file = DicomTrapTest.build(trap);
            try {
                reader.read(new ByteArrayInputStream(file), trap.declaredSize() != null ? trap.declaredSize() : file.length);
            } catch (DicomRejectedException e) {
                DicomTrapTest.assertMessageIsFixed(e);
                rejected += e.reason() == trap.expected() ? 1 : 0;
            }
        }

        List<Corpus.Image> valid = Corpus.all();
        int accepted = 0;
        for (Corpus.Image image : valid) {
            byte[] file = image.bytes();
            accepted += reader.read(new ByteArrayInputStream(file), file.length).image().pixelCount() > 0 ? 1 : 0;
        }

        Random rnd = new Random(TEST_SEED_FILES);
        byte[] base = DicomFuzzTest.base();
        int crashes = 0;
        long worst = 0;
        for (int i = 0; i < MUTATIONS; i++) {
            byte[] file = DicomFuzzTest.mutate(base, rnd);
            long start = System.nanoTime();
            try {
                reader.read(new ByteArrayInputStream(file), file.length);
            } catch (DicomRejectedException expected) {
                crashes += expected.reason() == DicomRejectedException.Reason.TIMEOUT ? 1 : 0;
            } catch (RuntimeException | Error e) {
                crashes++;
            }
            worst = Math.max(worst, (System.nanoTime() - start) / 1_000_000);
        }

        ObjectiveReport.write("O1", "O1 : fichiers contrôlés avant traitement", """
                | Mesure | Résultat |
                |---|---|
                | Fichiers piégés rejetés avec le bon motif | %s |
                | Images valides du corpus lues | %s |
                | Mutations sans plantage ni délai dépassé | %s |
                | Mutation la plus longue | %d ms (limite 30 s) |
                """.formatted(ObjectiveReport.rate(rejected, traps.size()), ObjectiveReport.rate(accepted, valid.size()),
                ObjectiveReport.rate(MUTATIONS - crashes, MUTATIONS), worst));
        assertTrue(traps.size() >= 30 && valid.size() >= 20, "effectifs");
        assertEquals(traps.size(), rejected);
        assertEquals(valid.size(), accepted);
        assertEquals(0, crashes);
        assertTrue(worst < LIMIT_MS, worst + " ms");
    }
}
