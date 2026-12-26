package tn.medimagetrust.audit;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.OptionalInt;
import java.util.Set;

/** {@link AlertCounters} en mémoire (tests seulement), mêmes règles que la base : une alerte par acteur et par fenêtre. */
public final class InMemoryAlertCounters implements AlertCounters {

    private final AuditStore chain;
    private final Map<String, List<Instant>> times = new HashMap<>();
    private final Map<String, Instant> raised = new HashMap<>();

    public InMemoryAlertCounters(AuditStore chain) {
        this.chain = chain;
    }

    @Override
    public synchronized OptionalInt count(AlertRule rule, Set<EventType> types, int threshold, Duration window,
                                          AuditEvent event) {
        String key = rule + "|" + event.actor();
        Instant since = event.timestamp().minus(window);
        List<Instant> seen = times.computeIfAbsent(key, k -> new ArrayList<>());
        seen.add(event.timestamp());
        int total = (int) seen.stream().filter(t -> t.isAfter(since)).count();
        Instant last = raised.get(key);
        if (total < threshold || last != null && last.isAfter(since)) {
            return OptionalInt.empty();
        }
        raised.put(key, event.timestamp());
        chain.appendNext(new AuditEvent(event.timestamp(), EventType.ALERT_RAISED, "system", rule.name(), Result.SUCCESS,
                event.correlationId()));
        return OptionalInt.of(total);
    }
}
