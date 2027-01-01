package tn.medimagetrust.audit;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.util.HexFormat;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

/**
 * Vecteurs communs Java / PostgreSQL (SEC09) : {@code db/test/audit_hash_vectors.tsv} donne, pour des entrées fixes,
 * l'{@code entry_hash} attendu. Ce test le recalcule avec {@link AuditChain} ; {@code db/test/001_audit_log_test.sql}
 * insère les mêmes lignes, et le trigger d'insertion refuse toute ligne dont le hash diffère. Une divergence d'un côté
 * (ordre des clés, format de {@code ts}, étiquette) fait échouer l'un des deux tests.
 *
 * <p>{@code audit_hash_vectors.tsv} est le cas d'un tenant unique (chaîne historique, genèse à zéro) ;
 * {@code audit_hash_vectors_tenants.tsv} entrelace deux tenants, chacun chaîné depuis sa genèse
 * ({@link InMemoryAuditStore#genesis()}), avec sa propre séquence : relu aussi par
 * {@code db/test/002_audit_log_multi_tenant_test.sql}.</p>
 */
class AuditHashVectorsTest {

    private static final Path VECTORS = Path.of("db", "test", "audit_hash_vectors.tsv");
    private static final Path TENANT_VECTORS = Path.of("db", "test", "audit_hash_vectors_tenants.tsv");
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

    @Test
    void javaComputesTheExpectedEntryHashPerTenant() throws IOException {
        List<String> lines = Files.readAllLines(TENANT_VECTORS, StandardCharsets.UTF_8).stream()
                .filter(l -> !l.isBlank()).toList();
        assertTrue(lines.size() >= 6, "au moins 6 vecteurs attendus");
        Map<UUID, InMemoryAuditStore> stores = new HashMap<>();
        for (String line : lines) {
            String[] f = line.split("	", -1);
            assertEquals(11, f.length, "11 colonnes attendues : " + line);
            UUID tenant = UUID.fromString(f[0]);
            InMemoryAuditStore store = stores.computeIfAbsent(tenant, InMemoryAuditStore::new);
            long seq = Long.parseLong(f[1]);
            assertEquals(store.head().map(h -> h.seq() + 1).orElse(1L), seq, "séquence propre au tenant");
            AuditEvent event = new AuditEvent(Instant.ofEpochMilli(Long.parseLong(f[2])), EventType.valueOf(f[3]),
                    f[4], f[5], Result.valueOf(f[6]), f[7], f[8]);
            byte[] prev = HEX.parseHex(f[9]);
            assertArrayEquals(store.head().map(AuditEntry::entryHash).orElseGet(store::genesis), prev,
                    "prev_hash du vecteur " + f[0] + "/" + seq);
            AuditEntry entry = AuditChain.build(seq, event, prev);
            assertEquals(f[10], HEX.formatHex(entry.entryHash()), "entry_hash du vecteur " + f[0] + "/" + seq);
            store.append(entry);
        }
        assertEquals(2, stores.size(), "deux tenants");
        stores.forEach((tenant, store) -> assertTrue(verify(store).ok(), "chaîne vérifiée seule : " + tenant));
        // Chaîne d'un tenant présentée comme celle d'un autre (ou comme la chaîne historique) : genèse refusée.
        List<UUID> tenants = List.copyOf(stores.keySet());
        InMemoryAuditStore moved = new InMemoryAuditStore(tenants.get(1)) {
            {
                stores.get(tenants.get(0)).range(1, Long.MAX_VALUE).forEach(e -> entries.put(e.seq(), e));
            }
        };
        assertFalse(verify(moved).ok(), "chaîne de A vérifiée avec la genèse de B");
        InMemoryAuditStore legacy = new InMemoryAuditStore() {
            {
                stores.get(tenants.get(0)).range(1, Long.MAX_VALUE).forEach(e -> entries.put(e.seq(), e));
            }
        };
        assertFalse(verify(legacy).ok(), "chaîne de A vérifiée avec la genèse historique");
    }

    private static VerificationReport verify(AuditStore store) {
        return new AuditVerifier(store, new InMemoryAnchorStore(), new InMemoryAnchorStore(),
                new InMemoryLogKeyProvider(1), new InMemoryAlertSink(), Clock.systemUTC()).verify();
    }
}
