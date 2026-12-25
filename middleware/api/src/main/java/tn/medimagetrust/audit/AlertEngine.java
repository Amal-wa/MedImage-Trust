package tn.medimagetrust.audit;

import java.time.Duration;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.List;
import java.util.Objects;
import java.util.Set;

import tn.medimagetrust.common.audit.AlertPolicy;

/**
 * Règles d'alerte pilotées par les événements : A1, A1B, A2, A3, A4, A5, A6 (SEC07, SEC02).
 * A7 (rupture de chaîne) vient de {@link AuditVerifier}.
 *
 * <p>Seuils : {@link AlertPolicy}. Les connexions et les comptes sont gérés par iam, qui n'appelle pas ce moteur : là, A1, A1B et
 * A5 sont levées par la base (V16), avec des compteurs partagés par toutes les instances.</p>
 *
 * <p>Évaluation synchrone à chaque entrée : l'alerte existe dès l'écriture, bien en deçà des 60 s exigées. Ce moteur n'a aucun
 * état : les règles à seuil sont comptées par {@link AlertCounters}, en base, sur l'horodatage des événements, par acteur. Une
 * règle à seuil lève une alerte par acteur et par fenêtre ; ses répétitions font avancer son compteur.
 * A5, A6 et SERVICE_NOT_CONFIGURED (seuil 1) alertent à chaque événement.
 */
public final class AlertEngine {

    private record Spec(AlertRule rule, Set<EventType> types, int threshold, Duration window) {
    }

    private static final List<Spec> SPECS = List.of(
            new Spec(AlertRule.A1, EnumSet.of(EventType.AUTH_FAILURE), AlertPolicy.ACCOUNT_FAILURES,
                    AlertPolicy.ACCOUNT_FAILURES_WINDOW),
            new Spec(AlertRule.A1B, EnumSet.of(EventType.AUTH_FAILURE), AlertPolicy.ACCOUNT_FAILURES_SLOW,
                    AlertPolicy.WATCH_WINDOW),
            new Spec(AlertRule.A2, EnumSet.of(EventType.FILE_REJECTED), AlertPolicy.REJECTED_FILES,
                    AlertPolicy.REJECTED_FILES_WINDOW),
            new Spec(AlertRule.A3, EnumSet.of(EventType.EXTRACTION_DENIED), AlertPolicy.REFUSED_EXTRACTIONS,
                    AlertPolicy.REFUSED_EXTRACTIONS_WINDOW),
            new Spec(AlertRule.A4, EnumSet.of(EventType.COPY_ISSUED_DEGRADED, EventType.ROI_REFUSED),
                    AlertPolicy.DEGRADED_EMISSIONS, AlertPolicy.DEGRADED_EMISSIONS_WINDOW),
            new Spec(AlertRule.A5, EnumSet.of(EventType.ROLE_CHANGE), 1, Duration.ZERO),
            new Spec(AlertRule.A6, EnumSet.of(EventType.ORIGINAL_HASH_MISMATCH), 1, Duration.ZERO),
            new Spec(AlertRule.SERVICE_NOT_CONFIGURED, EnumSet.of(EventType.SERVICE_NOT_CONFIGURED), 1, Duration.ZERO));

    private final AlertCounters counters;

    public AlertEngine(AlertCounters counters) {
        this.counters = Objects.requireNonNull(counters, "counters");
    }

    /** Vrai si l'alerte de cette règle est inscrite dans la chaîne par {@link AlertCounters}, avec son compteur. */
    static boolean counted(AlertRule rule) {
        return SPECS.stream().anyMatch(s -> s.rule() == rule && s.threshold() > 1);
    }

    /** Évalue une entrée déjà écrite ; renvoie les alertes à lever (souvent vide). */
    public List<Alert> evaluate(AuditEntry entry) {
        return evaluate(entry.event(), entry.seq());
    }

    /** Évalue un événement écrit par la base ; {@code seq} vaut -1 si le numéro de son entrée n'est pas connu. */
    List<Alert> evaluate(AuditEvent e, long seq) {
        List<Alert> out = new ArrayList<>();
        for (Spec spec : SPECS) {
            if (!spec.types().contains(e.type())) {
                continue;
            }
            if (spec.threshold() == 1) {
                String subject = spec.rule() == AlertRule.A6 ? e.resource() : e.actor();
                out.add(new Alert(spec.rule(), subject, e.timestamp(), 1, seq, e.correlationId()));
            } else {
                counters.count(spec.rule(), spec.types(), spec.threshold(), spec.window(), e).ifPresent(n ->
                        out.add(new Alert(spec.rule(), e.actor(), e.timestamp(), n, seq, e.correlationId())));
            }
        }
        return out;
    }
}
