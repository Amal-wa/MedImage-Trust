package tn.medimagetrust.api.data;

import tn.medimagetrust.audit.AlertCounters;
import tn.medimagetrust.audit.AlertRule;
import tn.medimagetrust.audit.AuditEvent;
import tn.medimagetrust.audit.AuditException;
import tn.medimagetrust.audit.EventType;
import tn.medimagetrust.common.data.DataSessions;

import java.time.Duration;
import java.util.Objects;
import java.util.OptionalInt;
import java.util.Set;
import java.util.UUID;

/**
 * Règles à seuil comptées dans la chaîne d'audit d'un tenant : le journal est le seul compteur. Rien à garder, à purger ni à
 * rétablir après un redémarrage. L'alerte et son nombre d'occurrences sont ceux de {@code security_alert} (V16).
 */
public final class PostgresAlertCounters implements AlertCounters {

    private final DataSessions sessions;
    private final UUID tenant;

    public PostgresAlertCounters(DataSessions sessions, UUID tenant) {
        this.sessions = Objects.requireNonNull(sessions, "sessions");
        this.tenant = Objects.requireNonNull(tenant, "tenant");
    }

    @Override
    public OptionalInt count(AlertRule rule, Set<EventType> types, int threshold, Duration window, AuditEvent event) {
        try {
            return sessions.inTransaction(tenant, s -> new AuditRepository_(s).activityAlert(tenant, rule.name(),
                    types.stream().map(EventType::name).toList(), event.actor(), threshold, window, event.correlationId(),
                    event.timestamp()));
        } catch (RuntimeException e) {
            throw new AuditException("Alertes indisponibles");
        }
    }
}
