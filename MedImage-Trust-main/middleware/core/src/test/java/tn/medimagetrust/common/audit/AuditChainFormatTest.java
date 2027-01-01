package tn.medimagetrust.common.audit;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.common.tenant.TenantIds;
import tn.medimagetrust.common.testsupport.TestTokens;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * Format de la chaîne d'audit côté core : mêmes octets que api et PostgreSQL, prouvés par les vecteurs communs
 * {@code api/db/test/audit_hash_vectors.tsv} (fichier relu tel quel, jamais recopié).
 */
@Tag("SEC07")
@DisplayName("Chaîne d'audit (core) : vecteurs communs Java api / PostgreSQL, listes blanches")
class AuditChainFormatTest {

    private static final Path VECTORS = Path.of("..", "api", "db", "test", "audit_hash_vectors.tsv");
    private static final Path TENANT_VECTORS = Path.of("..", "api", "db", "test", "audit_hash_vectors_tenants.tsv");
    private static final HexFormat HEX = HexFormat.of();
    private static final UUID TENANT = TestTokens.TENANT_ID;

    @Test
    @DisplayName("Chaque vecteur commun : même entry_hash, chaînage depuis la genèse")
    void commonVectors() throws IOException {
        List<String> lines = Files.readAllLines(VECTORS, StandardCharsets.UTF_8).stream()
                .filter(l -> !l.isBlank()).toList();
        assertTrue(lines.size() >= 5, "au moins 5 vecteurs attendus");
        byte[] previous = AuditChainFormat.GENESIS;
        for (String line : lines) {
            String[] f = line.split("\t", -1);
            AuditChainFormat.Entry e = new AuditChainFormat.Entry(Long.parseLong(f[0]), Long.parseLong(f[1]), f[2],
                    f[3], f[4], f[5], f[6], f[7]);
            byte[] prev = HEX.parseHex(f[8]);
            assertArrayEquals(previous, prev, "chaînage du vecteur " + f[0]);
            byte[] hash = AuditChainFormat.entryHash(prev, e);
            assertEquals(f[9], HEX.formatHex(hash), "entry_hash du vecteur " + f[0]);
            previous = hash;
        }
    }

    @Test
    @DisplayName("Valeur hors liste blanche (CRLF, @, espace, résultat inconnu, condensat majuscule) : refus")
    void whitelist() {
        assertThrows(IllegalArgumentException.class,
                () -> new AuditChainFormat.Entry(1, 0, "AUTH_SUCCESS", "a\r\nb", "r", "SUCCESS", "c", ""));
        assertThrows(IllegalArgumentException.class,
                () -> new AuditChainFormat.Entry(1, 0, "AUTH_SUCCESS", "dr@chu", "r", "SUCCESS", "c", ""));
        assertThrows(IllegalArgumentException.class,
                () -> new AuditChainFormat.Entry(1, 0, "AUTH_SUCCESS", "a", "r s", "SUCCESS", "c", ""));
        assertThrows(IllegalArgumentException.class,
                () -> new AuditChainFormat.Entry(1, 0, "AUTH_SUCCESS", "a", "r", "OK", "c", ""));
        assertThrows(IllegalArgumentException.class,
                () -> new AuditChainFormat.Entry(1, 0, "AUTH_SUCCESS", "a", "r", "SUCCESS", "c_1", ""));
        assertThrows(IllegalArgumentException.class,
                () -> new AuditChainFormat.Entry(1, 0, "AUTH_SUCCESS", "a", "r", "SUCCESS", "c", "AB".repeat(32)));
        assertThrows(IllegalArgumentException.class,
                () -> new AuditChainFormat.Entry(0, 0, "AUTH_SUCCESS", "a", "r", "SUCCESS", "c", ""));
    }

    @Test
    @DisplayName("Événement commun : TOKEN_REVOKED → LOGOUT, KEY_ROTATION → KEY_ROTATION, type exact dans la ressource")
    void entryForCommonEvent() {
        AuditEvent logout = new AuditEvent(TENANT, AuditEventType.TOKEN_REVOKED, Instant.ofEpochMilli(1_796_083_300_000L),
                "3f2c9e1a-7b4d-4c1e", "u-7f3a9c", null, AuditOutcome.SUCCESS, "logout");
        AuditChainFormat.Entry e = AuditChainFormat.entryFor(4, logout);
        assertEquals("LOGOUT", e.type());
        assertEquals("TOKEN_REVOKED:logout", e.resource());
        assertEquals("SUCCESS", e.result());
        AuditEvent rotation = new AuditEvent(TenantIds.PLATFORM, AuditEventType.KEY_ROTATION, Instant.EPOCH, "none", "system",
                "k4.pid.x", AuditOutcome.SUCCESS, "key_activated");
        assertEquals("KEY_ROTATION", AuditChainFormat.entryFor(1, rotation).type());
        AuditEvent rejected = new AuditEvent(TenantIds.PLATFORM, AuditEventType.AUTH_TOKEN_REJECTED, Instant.EPOCH, "none", "anonymous",
                null, AuditOutcome.FAILURE, "invalid_token");
        assertEquals("DENIED", AuditChainFormat.entryFor(1, rejected).result());
    }

    @Test
    @DisplayName("Genèse par tenant : déterministe, propre au tenant, distincte de la genèse historique (zéros)")
    void genesisPerTenant() {
        UUID other = UUID.fromString("0b7e5c2d-1a3f-4e6b-8c9d-2f4a6b8c0d1e");
        byte[] g = AuditChainFormat.genesis(TENANT);
        assertArrayEquals(AuditChainFormat.entryHash(AuditChainFormat.GENESIS,
                ("{\"tid\":\"" + TENANT + "\"}").getBytes(StandardCharsets.UTF_8)), g);
        assertArrayEquals(g, AuditChainFormat.genesis(TENANT));
        assertEquals(32, g.length);
        assertFalse(Arrays.equals(g, AuditChainFormat.genesis(other)));
        assertFalse(Arrays.equals(g, AuditChainFormat.GENESIS));
        assertThrows(NullPointerException.class, () -> AuditChainFormat.genesis(null));
    }

    @Test
    @DisplayName("Vecteurs multi-tenant : deux chaînes entrelacées, chacune depuis sa genèse, séquences propres")
    void tenantVectors() throws IOException {
        List<String> lines = Files.readAllLines(TENANT_VECTORS, StandardCharsets.UTF_8).stream()
                .filter(l -> !l.isBlank()).toList();
        assertTrue(lines.size() >= 6, "au moins 6 vecteurs attendus");
        Map<UUID, byte[]> previous = new HashMap<>();
        Map<UUID, Long> seqs = new HashMap<>();
        for (String line : lines) {
            String[] f = line.split("	", -1);
            assertEquals(11, f.length, "11 colonnes attendues : " + line);
            UUID tenant = UUID.fromString(f[0]);
            long seq = Long.parseLong(f[1]);
            assertEquals(seqs.getOrDefault(tenant, 0L) + 1, seq, "séquence propre au tenant");
            AuditChainFormat.Entry e = new AuditChainFormat.Entry(seq, Long.parseLong(f[2]), f[3], f[4], f[5], f[6],
                    f[7], f[8]);
            byte[] prev = HEX.parseHex(f[9]);
            assertArrayEquals(previous.getOrDefault(tenant, AuditChainFormat.genesis(tenant)), prev,
                    "chaînage du vecteur " + f[0] + "/" + seq);
            byte[] hash = AuditChainFormat.entryHash(prev, e);
            assertEquals(f[10], HEX.formatHex(hash), "entry_hash du vecteur " + f[0] + "/" + seq);
            previous.put(tenant, hash);
            seqs.put(tenant, seq);
        }
        assertEquals(2, seqs.size(), "deux tenants");
    }
}
