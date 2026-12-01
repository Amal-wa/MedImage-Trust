package tn.medimagetrust.audit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import org.junit.jupiter.api.Test;

/**
 * Vecteurs communs Java / PostgreSQL (SEC09) : {@code db/test/audit_hash_vectors.tsv} donne, pour des entrées fixes,
 * l'{@code entry_hash} attendu. Ce test le recalcule avec {@link AuditChain} ; {@code db/test/001_audit_log_test.sql}
 * insère les mêmes lignes, et le trigger d'insertion refuse toute ligne dont le hash diffère. Une divergence d'un côté
 * (ordre des clés, format de {@code ts}, étiquette) fait échouer l'un des deux tests.
 */
class AuditHashVectorsTest {

    private static final Path VECTORS = Path.of("db", "test", "audit_hash_vectors.tsv");
    private static final HexFormat HEX = HexFormat.of();

    @Test
    void javaComputesTheExpectedEntryHash() throws IOException {
        List<String> lines = Files.readAllLines(VECTORS, StandardCharsets.UTF_8).stream()
                .filter(l -> !l.isBlank()).toList();
        assertTrue(lines.size() >= 3, "au moins 3 vecteurs attendus");
        byte[] previous = AuditChain.GENESIS;
        long expectedSeq = 1;
        for (String line : lines) {
            String[] f = line.split("\t", -1);
            assertEquals(10, f.length, "10 colonnes attendues : " + line);
            long seq = Long.parseLong(f[0]);
            assertEquals(expectedSeq++, seq, "vecteurs chaînés depuis la genèse");
            AuditEvent event = new AuditEvent(Instant.ofEpochMilli(Long.parseLong(f[1])), EventType.valueOf(f[2]),
                    f[3], f[4], Result.valueOf(f[5]), f[6], f[7]);
            byte[] prev = HEX.parseHex(f[8]);
            assertArrayEquals(previous, prev, "prev_hash du vecteur " + seq + " = entry_hash du précédent");
            byte[] hash = AuditChain.hash(prev, AuditChain.canonical(seq, event));
            assertEquals(f[9], HEX.formatHex(hash), "entry_hash du vecteur " + seq);
            previous = hash;
        }
    }
}
