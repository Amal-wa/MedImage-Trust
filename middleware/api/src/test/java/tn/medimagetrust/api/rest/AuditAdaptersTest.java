package tn.medimagetrust.api.rest;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.audit.AlertEngine;
import tn.medimagetrust.audit.AlertRule;
import tn.medimagetrust.audit.AuditEntry;
import tn.medimagetrust.audit.AuditLog;
import tn.medimagetrust.audit.EventType;
import tn.medimagetrust.audit.InMemoryAlertSink;
import tn.medimagetrust.audit.InMemoryAuditStore;
import tn.medimagetrust.audit.Result;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.dicom.DicomAuditSink;
import tn.medimagetrust.dicom.DicomReader;
import tn.medimagetrust.dicom.DicomRejectedException;

import java.io.ByteArrayInputStream;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

@Tag("SEC07")
@DisplayName("Adaptateurs d'audit : événements de core → journal chaîné ; lecture DICOM → journal commun")
class AuditAdaptersTest {

    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-11-30T10:00:00Z"), ZoneOffset.UTC);

    /** Destinataire de test (src/test seulement). */
    private static final class Recording implements AuditSink {
        final List<AuditEvent> events = new ArrayList<>();

        @Override
        public void record(AuditEvent event) {
            events.add(event);
        }
    }

    @Test
    @DisplayName("AUTH_TOKEN_REJECTED → ACCESS_DENIED / DENIED, type exact et motif gardés dans la ressource")
    void tokenRejectedInChain() {
        AuditLog log = new AuditLog(new InMemoryAuditStore(), null, null);
        new AuditChainSink(log).record(AuditEvent.of(AuditEventType.AUTH_TOKEN_REJECTED, null, null,
                AuditOutcome.FAILURE, "invalid_token", CLOCK));
        AuditEntry entry = log.head().orElseThrow();
        assertEquals(1, entry.seq());
        assertEquals(EventType.ACCESS_DENIED, entry.event().type());
        assertEquals(Result.DENIED, entry.event().result());
        assertEquals("anonymous", entry.event().actor());
        assertEquals("AUTH_TOKEN_REJECTED:invalid_token", entry.event().resource());
        assertEquals("none", entry.event().correlationId());
    }

    @Test
    @DisplayName("Tous les types, avec ressource ou motif de longueur maximale, s'écrivent dans la chaîne")
    void everyTypeFits() {
        AuditChainSink sink = new AuditChainSink(new AuditLog(new InMemoryAuditStore(), null, null));
        for (AuditEventType type : AuditEventType.values()) {
            for (AuditOutcome outcome : AuditOutcome.values()) {
                assertDoesNotThrow(() -> sink.record(AuditEvent.of(type, "u-" + "x".repeat(62), "r".repeat(40),
                        outcome, "m".repeat(32), CLOCK)), type.name());
                assertDoesNotThrow(() -> sink.record(AuditEvent.of(type, null, null, outcome, "m".repeat(32), CLOCK)),
                        type.name());
            }
        }
    }

    @Test
    @DisplayName("PRIVILEGE_CHANGE → ROLE_CHANGE : l'alerte A5 est levée et inscrite dans la chaîne")
    void privilegeChangeRaisesA5() {
        InMemoryAlertSink alerts = new InMemoryAlertSink();
        AuditLog log = new AuditLog(new InMemoryAuditStore(), new AlertEngine(), alerts);
        new AuditChainSink(log).record(AuditEvent.of(AuditEventType.PRIVILEGE_CHANGE, "u-admin", "u-7f3a9c",
                AuditOutcome.SUCCESS, "role_granted", CLOCK));
        assertEquals(1, alerts.alerts(AlertRule.A5).size());
        assertEquals(EventType.ALERT_RAISED, log.head().orElseThrow().event().type());
    }

    @Test
    @DisplayName("Fichier DICOM à préambule exécutable : SUSPICIOUS_FILE audité, fichier rejeté")
    void dicomPreambleAudited() {
        Recording sink = new Recording();
        DicomReader reader = new DicomReader(new DicomAuditAdapter(Optional.of(sink), "u-7f3a9c", CLOCK));
        DicomRejectedException e = assertThrows(DicomRejectedException.class,
                () -> reader.read(new ByteArrayInputStream(polyglot()), polyglot().length));
        assertEquals(DicomRejectedException.Reason.SUSPICIOUS_PREAMBLE, e.reason());
        assertEquals(1, sink.events.size());
        AuditEvent ev = sink.events.get(0);
        assertEquals(AuditEventType.SUSPICIOUS_FILE, ev.type());
        assertEquals(AuditOutcome.FAILURE, ev.outcome());
        assertEquals("dicom_suspicious_preamble", ev.reason());
        assertEquals("u-7f3a9c", ev.actor());
    }

    @Test
    @DisplayName("Aucun journal disponible : l'événement DICOM fait rejeter le fichier (échec fermé)")
    void dicomWithoutAuditRejects() {
        DicomAuditAdapter adapter = new DicomAuditAdapter(Optional.empty(), null, CLOCK);
        assertThrows(IllegalStateException.class, () -> adapter.record(DicomAuditSink.Event.DICOM_SUSPICIOUS_TEXT));
        DicomReader reader = new DicomReader(adapter);
        assertThrows(DicomRejectedException.class,
                () -> reader.read(new ByteArrayInputStream(polyglot()), polyglot().length));
    }

    @Test
    @DisplayName("Texte suspect : SUSPICIOUS_FILE, SUCCESS (fichier accepté et signalé), jamais la valeur")
    void dicomSuspiciousText() {
        Recording sink = new Recording();
        new DicomAuditAdapter(Optional.of(sink), null, CLOCK).record(DicomAuditSink.Event.DICOM_SUSPICIOUS_TEXT);
        AuditEvent ev = sink.events.get(0);
        assertEquals(AuditOutcome.SUCCESS, ev.outcome());
        assertEquals("dicom_suspicious_text", ev.reason());
        assertEquals(null, ev.resource());
    }

    /** 132 octets : préambule PE (« MZ ») puis « DICM » à l'octet 128. */
    private static byte[] polyglot() {
        byte[] file = new byte[200];
        file[0] = 'M';
        file[1] = 'Z';
        file[2] = (byte) 0x90;
        file[128] = 'D';
        file[129] = 'I';
        file[130] = 'C';
        file[131] = 'M';
        return file;
    }
}
