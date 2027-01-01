package tn.medimagetrust.bench;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import tn.medimagetrust.crypto.Sha256;

/**
 * Images réelles publiques du banc des objectifs : fichiers de docs/CORPUS.md, lus dans {@code MEDIMAGE_CORPUS_DIR}, somme
 * SHA-256 du manifeste vérifiée à chaque lecture. Dossier absent ou fichier différent : échec, jamais un test sauté.
 */
public final class Corpus {
    private static final Path MANIFEST = Path.of("..", "..", "docs", "CORPUS.md");

    private Corpus() {}

    /** Image du manifeste ; {@code status} : statut attendu, {@code marquable} ou un code de refus. */
    public record Image(String name, String status, String sha256) {
        public boolean markable() { return CorpusBench.MARKABLE.equals(status); }

        /** Octets du fichier, après contrôle de leur somme. */
        public byte[] bytes() throws IOException {
            String dir = System.getenv("MEDIMAGE_CORPUS_DIR");
            assertNotNull(dir, "MEDIMAGE_CORPUS_DIR absent : lancer scripts/corpus/fetch-corpus.sh");
            byte[] file = Files.readAllBytes(Path.of(dir).resolve(name));
            assertEquals(sha256, HexFormat.of().formatHex(Sha256.hash(file)), "somme du manifeste : " + name);
            return file;
        }
    }

    public static List<Image> all() throws IOException {
        List<String> lines = Files.readAllLines(MANIFEST, StandardCharsets.UTF_8);
        List<Image> out = new ArrayList<>();
        for (CorpusBench.ManifestEntry e : CorpusBench.manifest(MANIFEST)) {
            String line = lines.stream().filter(l -> l.startsWith("| " + e.file() + " |")).findFirst().orElseThrow();
            out.add(new Image(e.file(), e.expectedStatus(), line.split("\\|", -1)[7].trim()));
        }
        return out;
    }

    public static List<Image> markables() throws IOException {
        return all().stream().filter(Image::markable).toList();
    }
}
