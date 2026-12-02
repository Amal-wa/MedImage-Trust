package tn.medimagetrust.common.audit;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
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
    private static final HexFormat HEX = HexFormat.of();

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
        AuditEvent logout = new AuditEvent(AuditEventType.TOKEN_REVOKED, Instant.ofEpochMilli(1_796_083_300_000L),
                "3f2c9e1a-7b4d-4c1e", "u-7f3a9c", null, AuditOutcome.SUCCESS, "logout");
        AuditChainFormat.Entry e = AuditChainFormat.entryFor(4, logout);
        assertEquals("LOGOUT", e.type());
        assertEquals("TOKEN_REVOKED:logout", e.resource());
        assertEquals("SUCCESS", e.result());
        AuditEvent rotation = new AuditEvent(AuditEventType.KEY_ROTATION, Instant.EPOCH, "none", "system",
                "k4.pid.x", AuditOutcome.SUCCESS, "key_activated");
        assertEquals("KEY_ROTATION", AuditChainFormat.entryFor(1, rotation).type());
        AuditEvent rejected = new AuditEvent(AuditEventType.AUTH_TOKEN_REJECTED, Instant.EPOCH, "none", "anonymous",
                null, AuditOutcome.FAILURE, "invalid_token");
        assertEquals("DENIED", AuditChainFormat.entryFor(1, rejected).result());
    }
}
