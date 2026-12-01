package tn.medimagetrust.common.testsupport;

import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditSink;

import java.util.ArrayList;
import java.util.List;

/** Destinataire d'audit qui garde les événements en mémoire : <b>tests seulement</b>. */
public final class RecordingAuditSink implements AuditSink {

    private final List<AuditEvent> events = new ArrayList<>();

    @Override
    public synchronized void record(AuditEvent event) {
        events.add(event);
    }

    public synchronized List<AuditEvent> events() {
        return List.copyOf(events);
    }
}
