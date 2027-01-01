package tn.medimagetrust.common.audit;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.common.log.Correlation;
import tn.medimagetrust.common.testsupport.RecordingAuditSink;
import tn.medimagetrust.common.testsupport.TestTokens;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

@Tag("SEC07")
@DisplayName("Événements d'audit : schéma fixe, aucune valeur reçue, échec fermé")
class AuditEventTest {

    private static final UUID TENANT = TestTokens.TENANT_ID;
    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-11-30T10:00:00Z"), ZoneOffset.UTC);

    @AfterEach
    void clear() {
        Correlation.clear();
    }

    @Test
    @DisplayName("of() : horodatage UTC, corrélation de la requête, acteur anonymous par défaut")
    void factory() {
        Correlation.set("corr-12345678");
        AuditEvent e = AuditEvent.of(TENANT, AuditEventType.ACCESS_DENIED, null, null, AuditOutcome.FAILURE, "etab_mismatch",
                CLOCK);
        assertEquals(Instant.parse("2026-11-30T10:00:00Z"), e.timestamp());
        assertEquals("corr-12345678", e.correlationId());
        assertEquals(AuditEvent.ANONYMOUS, e.actor());
        assertNull(e.resource());
    }

    @Test
    @DisplayName("Motif, acteur, ressource hors liste blanche : refusés (CRLF, espace, adresse, valeur libre)")
    void whitelist() {
        assertThrows(IllegalArgumentException.class, () -> AuditEvent.of(TENANT, AuditEventType.LOGIN_FAILURE, "u-1", null,
                AuditOutcome.FAILURE, "Mot de passe faux pour jean", CLOCK));
        assertThrows(IllegalArgumentException.class, () -> AuditEvent.of(TENANT, AuditEventType.LOGIN_FAILURE,
                "u-1\r\nFAUX", null, AuditOutcome.FAILURE, "bad_password", CLOCK));
        assertThrows(IllegalArgumentException.class, () -> AuditEvent.of(TENANT, AuditEventType.LOGIN_FAILURE,
                "jean@hopital.tn", null, AuditOutcome.FAILURE, "bad_password", CLOCK));
        assertThrows(IllegalArgumentException.class, () -> AuditEvent.of(TENANT, AuditEventType.DOWNLOAD, "u-1",
                "/var/data/patient.dcm", AuditOutcome.SUCCESS, "ok", CLOCK));
        assertThrows(IllegalArgumentException.class, () -> AuditEvent.of(TENANT, AuditEventType.DOWNLOAD, "u-1",
                "r".repeat(41), AuditOutcome.SUCCESS, "ok", CLOCK));
    }

    @Test
    @DisplayName("Audit.record : faux si aucun destinataire ou s'il échoue, vrai sinon")
    void failClosed() {
        AuditEvent e = AuditEvent.of(TENANT, AuditEventType.EMISSION, "u-1", "em-42", AuditOutcome.SUCCESS, "ok", CLOCK);
        assertFalse(Audit.record(Optional.empty(), e));
        assertFalse(Audit.record(Optional.of(ev -> {
            throw new IllegalStateException("panne");
        }), e));
        RecordingAuditSink sink = new RecordingAuditSink();
        assertTrue(Audit.record(Optional.of(sink), e));
        assertEquals(1, sink.events().size());
    }
}
