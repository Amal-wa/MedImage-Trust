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
import tn.medimagetrust.audit.InMemoryAlertCounters;
import tn.medimagetrust.audit.InMemoryAuditStore;
import tn.medimagetrust.audit.Result;
import tn.medimagetrust.common.audit.AuditChainFormat;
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
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

@Tag("SEC07")
@DisplayName("Adaptateurs d'audit : événements de core → journal chaîné ; lecture DICOM → journal commun")
class AuditAdaptersTest {

    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-11-30T10:00:00Z"), ZoneOffset.UTC);
    private static final UUID TENANT = UUID.fromString("6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04");
    private static final UUID OTHER = UUID.fromString("0b7e5c2d-1a3f-4e6b-8c9d-2f4a6b8c0d1e");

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
        new AuditChainSink(t -> log).record(AuditEvent.of(TENANT, AuditEventType.AUTH_TOKEN_REJECTED, null, null,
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
    @DisplayName("Une chaîne par tenant : séquences et genèses propres, l'écriture de B ne touche pas la chaîne de A")
    void oneChainPerTenant() {
        Map<UUID, InMemoryAuditStore> stores = new HashMap<>();
        AuditChainSink sink = new AuditChainSink(t -> new AuditLog(stores.computeIfAbsent(t, InMemoryAuditStore::new),
                null, null));
        sink.record(AuditEvent.of(TENANT, AuditEventType.LOGIN_SUCCESS, "u-a", null, AuditOutcome.SUCCESS, "ok", CLOCK));
        sink.record(AuditEvent.of(OTHER, AuditEventType.LOGIN_SUCCESS, "u-b", null, AuditOutcome.SUCCESS, "ok", CLOCK));
        sink.record(AuditEvent.of(TENANT, AuditEventType.DOWNLOAD, "u-a", "copy-1", AuditOutcome.SUCCESS, "ok", CLOCK));
        AuditLog a = sink.log(TENANT);
        AuditLog b = sink.log(OTHER);
        assertEquals(2, a.head().orElseThrow().seq());
        assertEquals(1, b.head().orElseThrow().seq());
        assertEquals("u-b", b.head().orElseThrow().event().actor());
        assertArrayEquals(AuditChainFormat.genesis(TENANT), stores.get(TENANT).get(1).orElseThrow().prevHash());
        assertArrayEquals(AuditChainFormat.genesis(OTHER), stores.get(OTHER).get(1).orElseThrow().prevHash());
    }

    /** Image attendue de chaque type commun dans la chaîne, pour un succès et pour un échec. */
    private static final Map<AuditEventType, EventType[]> EXPECTED = new EnumMap<>(Map.ofEntries(
            Map.entry(AuditEventType.LOGIN_SUCCESS, new EventType[] {EventType.AUTH_SUCCESS, EventType.AUTH_SUCCESS}),
            Map.entry(AuditEventType.LOGIN_FAILURE, new EventType[] {EventType.AUTH_FAILURE, EventType.AUTH_FAILURE}),
            Map.entry(AuditEventType.MFA_FAILURE, new EventType[] {EventType.AUTH_FAILURE, EventType.AUTH_FAILURE}),
            Map.entry(AuditEventType.TOKEN_REVOKED, new EventType[] {EventType.LOGOUT, EventType.LOGOUT}),
            Map.entry(AuditEventType.PRIVILEGE_CHANGE, new EventType[] {EventType.ROLE_CHANGE, EventType.ROLE_CHANGE}),
            Map.entry(AuditEventType.EMISSION, new EventType[] {EventType.COPY_ISSUED, EventType.COPY_ISSUED}),
            Map.entry(AuditEventType.DOWNLOAD, new EventType[] {EventType.COPY_DOWNLOADED, EventType.COPY_DOWNLOADED}),
            Map.entry(AuditEventType.VERIFICATION,
                    new EventType[] {EventType.VERIFICATION_PERFORMED, EventType.VERIFICATION_PERFORMED}),
            Map.entry(AuditEventType.EXTRACTION,
                    new EventType[] {EventType.EXTRACTION_PERFORMED, EventType.EXTRACTION_DENIED}),
            Map.entry(AuditEventType.ANALYSIS, new EventType[] {EventType.COPY_ANALYZED, EventType.COPY_ANALYZED}),
            Map.entry(AuditEventType.RESEARCH_EXPORT,
                    new EventType[] {EventType.RESEARCH_EXPORT, EventType.RESEARCH_EXPORT_REFUSED}),
            Map.entry(AuditEventType.ACCESS_DENIED, new EventType[] {EventType.ACCESS_DENIED, EventType.ACCESS_DENIED}),
            Map.entry(AuditEventType.AUTH_TOKEN_REJECTED,
                    new EventType[] {EventType.ACCESS_DENIED, EventType.ACCESS_DENIED}),
            Map.entry(AuditEventType.REAUTH_REQUIRED, new EventType[] {EventType.ACCESS_DENIED, EventType.ACCESS_DENIED}),
            Map.entry(AuditEventType.SUSPICIOUS_FILE,
                    new EventType[] {EventType.FILE_IMPORTED, EventType.FILE_REJECTED}),
            Map.entry(AuditEventType.IMPORT, new EventType[] {EventType.FILE_IMPORTED, EventType.FILE_REJECTED}),
            Map.entry(AuditEventType.EMISSION_DEGRADED,
                    new EventType[] {EventType.COPY_ISSUED_DEGRADED, EventType.COPY_ISSUED_DEGRADED}),
            Map.entry(AuditEventType.COPY_PREVIEW, new EventType[] {EventType.COPY_VIEWED, EventType.COPY_VIEWED}),
            Map.entry(AuditEventType.INTEGRITY_FAILURE,
                    new EventType[] {EventType.ORIGINAL_HASH_MISMATCH, EventType.ORIGINAL_HASH_MISMATCH}),
            Map.entry(AuditEventType.SERVICE_NOT_CONFIGURED,
                    new EventType[] {EventType.SERVICE_NOT_CONFIGURED, EventType.SERVICE_NOT_CONFIGURED}),
            Map.entry(AuditEventType.RONI_VALIDATED,
                    new EventType[] {EventType.ROI_VALIDATED, EventType.ROI_VALIDATED}),
            Map.entry(AuditEventType.RONI_REFUSED, new EventType[] {EventType.ROI_REFUSED, EventType.ROI_REFUSED}),
            Map.entry(AuditEventType.KEY_ROTATION, new EventType[] {EventType.KEY_ROTATION, EventType.KEY_ROTATION}),
            Map.entry(AuditEventType.LOGIN_REFUSED, new EventType[] {EventType.AUTH_FAILURE, EventType.AUTH_FAILURE}),
            Map.entry(AuditEventType.TOKEN_REFUSED, new EventType[] {EventType.AUTH_FAILURE, EventType.AUTH_FAILURE}),
            Map.entry(AuditEventType.SAME_ORIGIN_ACTIVATION,
                    new EventType[] {EventType.ALERT_RAISED, EventType.ALERT_RAISED}),
            Map.entry(AuditEventType.ACCOUNT_ADMIN, new EventType[] {EventType.ROLE_CHANGE, EventType.ROLE_CHANGE})));

    /**
     * Seuls regroupements admis (plusieurs types communs → un type de la chaîne) : variantes d'un même fait, comptées
     * ensemble par les alertes. Tout autre regroupement est une perte d'information et fait échouer le test.
     */
    private static final Map<EventType, Set<AuditEventType>> ALLOWED_GROUPS = Map.of(
            EventType.AUTH_FAILURE, EnumSet.of(AuditEventType.LOGIN_FAILURE, AuditEventType.MFA_FAILURE,
                    AuditEventType.LOGIN_REFUSED, AuditEventType.TOKEN_REFUSED),
            // Désactivation, réactivation ou nouveau second facteur d'un compte : changement de ses droits (alerte A5).
            EventType.ROLE_CHANGE, EnumSet.of(AuditEventType.PRIVILEGE_CHANGE, AuditEventType.ACCOUNT_ADMIN),
            // Fichier entrant : importé ou signalé, refusé ou suspect (alerte A2).
            EventType.FILE_IMPORTED, EnumSet.of(AuditEventType.SUSPICIOUS_FILE, AuditEventType.IMPORT),
            EventType.FILE_REJECTED, EnumSet.of(AuditEventType.SUSPICIOUS_FILE, AuditEventType.IMPORT),
            EventType.ACCESS_DENIED, EnumSet.of(AuditEventType.ACCESS_DENIED, AuditEventType.AUTH_TOKEN_REJECTED,
                    AuditEventType.REAUTH_REQUIRED));

    @Tag("SEC01")
    @Test
    @DisplayName("Chaque type commun a son image attendue : TOKEN_REVOKED → LOGOUT, DOWNLOAD → COPY_DOWNLOADED, etc.")
    void everyTypeMapsToItsExpectedChainType() {
        assertEquals(EnumSet.allOf(AuditEventType.class), EXPECTED.keySet(), "table de correspondance incomplète");
        AuditLog log = new AuditLog(new InMemoryAuditStore(), null, null);
        AuditChainSink sink = new AuditChainSink(t -> log);
        for (AuditEventType type : AuditEventType.values()) {
            AuditOutcome[] outcomes = {AuditOutcome.SUCCESS, AuditOutcome.FAILURE};
            for (int i = 0; i < outcomes.length; i++) {
                sink.record(AuditEvent.of(TENANT, type, "u-7f3a9c", null, outcomes[i], "test", CLOCK));
                tn.medimagetrust.audit.AuditEvent written = log.head().orElseThrow().event();
                assertEquals(EXPECTED.get(type)[i], written.type(), type + " / " + outcomes[i]);
                assertEquals(type.name() + ":test", written.resource(), "type commun exact gardé : " + type);
            }
        }
    }

    @Test
    @DisplayName("Aucune perte d'information : seuls les regroupements justifiés (échec d'authentification, accès refusé)")
    void noUnjustifiedGrouping() {
        Map<EventType, Set<AuditEventType>> preimages = new EnumMap<>(EventType.class);
        for (AuditEventType type : AuditEventType.values()) {
            for (AuditOutcome outcome : AuditOutcome.values()) {
                EventType image = AuditChainSink.type(AuditEvent.of(TENANT, type, null, null, outcome, "test", CLOCK));
                preimages.computeIfAbsent(image, k -> EnumSet.noneOf(AuditEventType.class)).add(type);
            }
        }
        preimages.forEach((image, types) -> {
            if (types.size() > 1) {
                assertEquals(ALLOWED_GROUPS.get(image), types, "regroupement non justifié vers " + image);
            }
        });
        assertEquals(EventType.LOGOUT, AuditChainSink.type(AuditEvent.of(TENANT, AuditEventType.TOKEN_REVOKED, "u-1", null,
                AuditOutcome.SUCCESS, "logout", CLOCK)));
        assertEquals(EventType.COPY_DOWNLOADED, AuditChainSink.type(AuditEvent.of(TENANT, AuditEventType.DOWNLOAD, "u-1",
                "copy-1", AuditOutcome.SUCCESS, "download", CLOCK)));
    }

    @Test
    @DisplayName("Tous les types, avec ressource ou motif de longueur maximale, s'écrivent dans la chaîne")
    void everyTypeFits() {
        AuditChainSink sink = new AuditChainSink(t -> new AuditLog(new InMemoryAuditStore(t), null, null));
        for (AuditEventType type : AuditEventType.values()) {
            for (AuditOutcome outcome : AuditOutcome.values()) {
                assertDoesNotThrow(() -> sink.record(AuditEvent.of(TENANT, type, "u-" + "x".repeat(62), "r".repeat(40),
                        outcome, "m".repeat(32), CLOCK)), type.name());
                assertDoesNotThrow(() -> sink.record(AuditEvent.of(TENANT, type, null, null, outcome, "m".repeat(32), CLOCK)),
                        type.name());
            }
        }
    }

    @Test
    @DisplayName("PRIVILEGE_CHANGE → ROLE_CHANGE : l'alerte A5 est levée et inscrite dans la chaîne")
    void privilegeChangeRaisesA5() {
        InMemoryAlertSink alerts = new InMemoryAlertSink();
        InMemoryAuditStore store = new InMemoryAuditStore();
        AuditLog log = new AuditLog(store, new AlertEngine(new InMemoryAlertCounters(store)), alerts);
        new AuditChainSink(t -> log).record(AuditEvent.of(TENANT, AuditEventType.PRIVILEGE_CHANGE, "u-admin", "u-7f3a9c",
                AuditOutcome.SUCCESS, "role_granted", CLOCK));
        assertEquals(1, alerts.alerts(AlertRule.A5).size());
        assertEquals(EventType.ALERT_RAISED, log.head().orElseThrow().event().type());
    }

    @Test
    @DisplayName("Fichier DICOM à préambule exécutable : SUSPICIOUS_FILE audité, fichier rejeté")
    void dicomPreambleAudited() {
        Recording sink = new Recording();
        DicomReader reader = new DicomReader(new DicomAuditAdapter(Optional.of(sink), TENANT, "u-7f3a9c", CLOCK));
        DicomRejectedException e = assertThrows(DicomRejectedException.class,
                () -> reader.read(new ByteArrayInputStream(polyglot()), polyglot().length));
        assertEquals(DicomRejectedException.Reason.SUSPICIOUS_PREAMBLE, e.reason());
        assertEquals(1, sink.events.size());
        AuditEvent ev = sink.events.get(0);
        assertEquals(AuditEventType.SUSPICIOUS_FILE, ev.type());
        assertEquals(AuditOutcome.FAILURE, ev.outcome());
        assertEquals("dicom_suspicious_preamble", ev.reason());
        assertEquals("u-7f3a9c", ev.actor());
        assertEquals(TENANT, ev.tenant(), "chaîne du tenant de l'utilisateur qui importe");
    }

    @Test
    @DisplayName("Aucun journal disponible : l'événement DICOM fait rejeter le fichier (échec fermé)")
    void dicomWithoutAuditRejects() {
        DicomAuditAdapter adapter = new DicomAuditAdapter(Optional.empty(), TENANT, null, CLOCK);
        assertThrows(IllegalStateException.class, () -> adapter.record(DicomAuditSink.Event.DICOM_SUSPICIOUS_TEXT));
        DicomReader reader = new DicomReader(adapter);
        assertThrows(DicomRejectedException.class,
                () -> reader.read(new ByteArrayInputStream(polyglot()), polyglot().length));
    }

    @Test
    @DisplayName("Texte suspect : SUSPICIOUS_FILE, SUCCESS (fichier accepté et signalé), jamais la valeur")
    void dicomSuspiciousText() {
        Recording sink = new Recording();
        new DicomAuditAdapter(Optional.of(sink), TENANT, null, CLOCK).record(DicomAuditSink.Event.DICOM_SUSPICIOUS_TEXT);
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
