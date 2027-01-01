package tn.medimagetrust.api.checks;

import java.time.Instant;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import tn.medimagetrust.watermark.PublicKeyStatusRegistry.KeyMetadata;
import tn.medimagetrust.watermark.PublicKeyStatusRegistry.KeyStatus;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

@DisplayName("Contrôle d'une copie : clé révoquée et niveau de confiance")
class CopyCheckServiceTest {

    private static final Instant START = Instant.parse("2026-01-01T00:00:00Z");
    private static final Instant REVOKED = Instant.parse("2026-06-01T00:00:00Z");

    private static KeyMetadata key(KeyStatus status, Instant validTo, Instant revokedAt) {
        return new KeyMetadata(3, 100, START, validTo, revokedAt, status, null);
    }

    @Test
    @DisplayName("Clé révoquée : lue comme retirée pour une copie inscrite avant la révocation, refusée sinon")
    void revokedKey() {
        KeyMetadata revoked = key(KeyStatus.REVOKED, null, REVOKED);
        KeyMetadata seen = CopyCheckService.beforeRevocation(revoked, REVOKED.minusSeconds(1));
        assertEquals(KeyStatus.ACTIVE, seen.status());
        assertTrue(seen.isValidAt(REVOKED.minusSeconds(1)));
        assertSame(revoked, CopyCheckService.beforeRevocation(revoked, REVOKED), "inscription au même instant : refus");
        assertSame(revoked, CopyCheckService.beforeRevocation(revoked, REVOKED.plusSeconds(1)));
        assertFalse(revoked.isValidAt(START.plusSeconds(1)));

        // Clé retirée, puis révoquée : la date de retrait compte toujours.
        KeyMetadata both = CopyCheckService.beforeRevocation(key(KeyStatus.REVOKED, START.plusSeconds(60), REVOKED),
                START.plusSeconds(120));
        assertEquals(KeyStatus.EXPIRED, both.status());
        assertFalse(both.isValidAt(START.plusSeconds(61)));

        KeyMetadata unknownDate = key(KeyStatus.REVOKED, null, null);
        assertSame(unknownDate, CopyCheckService.beforeRevocation(unknownDate, START), "date inconnue : refus");
        KeyMetadata active = key(KeyStatus.ACTIVE, null, null);
        assertSame(active, CopyCheckService.beforeRevocation(active, START));
    }

    @Test
    @DisplayName("Confiance : trois niveaux selon le rapport du score au seuil")
    void confidence() {
        assertEquals("faible", CopyCheckService.confidence(1.01));
        assertEquals("moyenne", CopyCheckService.confidence(CopyCheckService.MEDIUM_CONFIDENCE));
        assertEquals("elevee", CopyCheckService.confidence(CopyCheckService.HIGH_CONFIDENCE));
    }
}
