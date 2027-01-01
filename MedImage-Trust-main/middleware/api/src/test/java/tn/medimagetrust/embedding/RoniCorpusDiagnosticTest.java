package tn.medimagetrust.embedding;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.dicom.DicomAuditSink;
import tn.medimagetrust.dicom.DicomImage;
import tn.medimagetrust.dicom.DicomReader;

/**
 * Diagnostic de la détection de la RONI (profil 4) sur le corpus réel, sans assertion de résultat : seuil, polarité,
 * demi-contraste, et pour chaque coupe de premier plan {@code h} le nombre de candidats et l'état des trois contrôles
 * de stabilité à la première coupe de marge qui les satisfait. Rapport dans {@code target/corpus/roni-diagnostic.md}.
 *
 * <p>Le diagnostic du profil 3 (garde pixel par pixel) a été relevé avant le changement de profil : voir
 * api/docs/embedding.md, « Profil 4 : diagnostic du corpus ».</p>
 */
@Tag("corpus")
class RoniCorpusDiagnosticTest {
    private static final Pattern ROW = Pattern.compile("^\\| ([a-z0-9-]+\\.dcm) \\|", Pattern.MULTILINE);

    @Test
    void diagnostic() throws Exception {
        String dirName = System.getenv("MEDIMAGE_CORPUS_DIR");
        Assumptions.assumeTrue(dirName != null && !dirName.isBlank(), "MEDIMAGE_CORPUS_DIR absent");
        Path dir = Path.of(dirName);
        String manifest = Files.readString(Path.of("..", "..", "docs", "CORPUS.md"), StandardCharsets.UTF_8);
        List<String> lines = new ArrayList<>();
        lines.add("| Fichier | B | plage hors remplissage (B effectif) | T | Polarité | sombres / clairs (bord) | D_q | demi-contraste | coupes h : candidats → "
                + "RONI à la coupe j, bandes (blocs B, pixels P, polarité O) |");
        lines.add("|---|---|---|---|---|---|---|---|---|");
        Matcher m = ROW.matcher(manifest);
        while (m.find()) {
            lines.add(row(m.group(1), dir.resolve(m.group(1))));
        }
        String report = String.join("\n", lines) + "\n";
        System.out.println(report);
        Path out = Path.of("target", "corpus");
        Files.createDirectories(out);
        Files.writeString(out.resolve("roni-diagnostic.md"), report, StandardCharsets.UTF_8);
    }

    private static String row(String file, Path path) throws IOException {
        byte[] bytes = Files.readAllBytes(path);
        DicomImage d;
        try {
            d = new DicomReader(DicomAuditSink.NONE).read(new ByteArrayInputStream(bytes), bytes.length);
        } catch (Exception e) {
            return "| " + file + " | rejeté |";
        }
        RoniDetector.Diagnostic diag = RoniDetector.diagnose(d.image());
        PixelImage img = d.image();
        int min = Integer.MAX_VALUE;
        int max = Integer.MIN_VALUE;
        for (int i = 0; i < img.pixelCount(); i++) {
            int v = img.valueAt(i);
            if (img.isPadding(v)) continue;
            min = Math.min(min, v);
            max = Math.max(max, v);
        }
        int effective = 32 - Integer.numberOfLeadingZeros(Math.max(1, max - min));
        StringBuilder cuts = new StringBuilder();
        for (int h = 0; h < EmbeddingProfile.FOREGROUND_CUT_COUNT; h++) {
            RoniDetector.CutDiagnostic shown = null;
            for (RoniDetector.CutDiagnostic c : diag.cuts()) {
                if (c.h() != h) continue;
                if (shown == null) shown = c;
                if (c.blockBandEmpty() && c.pixelBandEmpty() && c.polarityStable()) {
                    shown = c;
                    break;
                }
            }
            cuts.append(String.format(Locale.ROOT, "h%d(H=%d) : %d → %d j%d %s%s%s ; ", h, shown.cutH(),
                    shown.candidates(), shown.roni(), shown.j(), shown.blockBandEmpty() ? "B" : "b",
                    shown.pixelBandEmpty() ? "P" : "p", shown.polarityStable() ? "O" : "o"));
        }
        return String.format(Locale.ROOT, "| %s | %d | %d … %d (%d) | %d | %s | %d / %d | %d | %d | %s |", file,
                d.image().bitsStored(), min - d.storedValueOffset(), max - d.storedValueOffset(), effective, diag.threshold(), diag.polarity(), diag.dark(), diag.light(), diag.dq(),
                diag.halfContrast(), cuts);
    }
}
