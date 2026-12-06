package tn.medimagetrust.api.rest;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import tn.medimagetrust.audit.AuditChain;
import tn.medimagetrust.audit.EventType;
import tn.medimagetrust.audit.Result;
import tn.medimagetrust.common.audit.AuditChainFormat;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditEventType;
import tn.medimagetrust.common.audit.AuditOutcome;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * Deux écrivains de la chaîne (api : {@link AuditChainSink} et {@link AuditChain} ; iam : {@code RepositoryAuditSink}), un seul
 * format ({@link AuditChainFormat} de core) : chaque type commun, en succès et en échec, donne un {@code EventType}
 * existant, et l'entrée écrite par api a les mêmes octets canoniques et le même {@code entry_hash} que celle d'iam.
 */
@Tag("SEC07")
@DisplayName("Chaîne d'audit : api et core (iam) produisent les mêmes entrées, octet pour octet")
class AuditChainMappingSyncTest {

    private static final UUID TENANT = UUID.fromString("6f1c2a9e-4b7d-4e10-9a3c-5d2f8e7b1a04");
    private static final Clock CLOCK = Clock.fixed(Instant.parse("2026-12-01T10:00:00.123Z"), ZoneOffset.UTC);

    @Test
    @DisplayName("Chaque type commun, en succès et en échec, avec ressource ou motif : mêmes champs et même hash")
    void sameEntriesForEveryCommonType() {
        byte[] prev = AuditChain.GENESIS;
        long seq = 1;
        for (AuditEventType type : AuditEventType.values()) {
            for (AuditOutcome outcome : AuditOutcome.values()) {
                for (String resource : new String[] {null, "r-" + "x".repeat(38)}) {
                    AuditEvent event = AuditEvent.of(TENANT, type, "u-7f3a9c", resource, outcome,
                            "m".repeat(32), CLOCK);
                    EventType apiType = AuditChainSink.type(event);
                    Result apiResult = AuditChainSink.result(event);
                    String apiResource = AuditChainSink.resource(event);
                    assertEquals(apiType.name(), AuditChainFormat.chainType(event), type + "/" + outcome);
                    assertEquals(apiResult.name(), AuditChainFormat.chainResult(event), type + "/" + outcome);
                    assertEquals(apiResource, AuditChainFormat.chainResource(event), type + "/" + outcome);

                    tn.medimagetrust.audit.AuditEvent apiEvent = new tn.medimagetrust.audit.AuditEvent(
                            event.timestamp(), apiType, event.actor(), apiResource, apiResult, event.correlationId());
                    AuditChainFormat.Entry coreEntry = AuditChainFormat.entryFor(seq, event);
                    assertArrayEquals(AuditChain.canonical(seq, apiEvent), AuditChainFormat.canonical(coreEntry),
                            "forme canonique " + type + "/" + outcome);
                    byte[] apiHash = AuditChain.hash(prev, AuditChain.canonical(seq, apiEvent));
                    assertArrayEquals(apiHash, AuditChainFormat.entryHash(prev, coreEntry), "entry_hash " + type);
                    prev = apiHash;
                    seq++;
                }
            }
        }
    }
}
