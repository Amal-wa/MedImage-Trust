package tn.medimagetrust.common.audit;

import tn.medimagetrust.common.log.Correlation;

import java.time.Clock;
import java.time.Instant;
import java.util.Objects;
import java.util.regex.Pattern;

/**
 * Événement d'audit à schéma fixe. Aucun champ ne porte une valeur reçue d'un client.
 *
 * @param type          type (liste fermée)
 * @param timestamp     instant UTC
 * @param correlationId identifiant de corrélation de la requête ({@code [A-Za-z0-9-]}, 64 caractères au plus)
 * @param actor         {@code sub} pseudonyme du compte, ou {@value #ANONYMOUS}
 * @param resource      identifiant opaque de la ressource ({@code [A-Za-z0-9._:-]}, 40 caractères au plus), ou null
 * @param outcome       résultat
 * @param reason        code court fixé par le code ({@code [a-z0-9_]}, 32 caractères au plus), jamais une valeur reçue
 */
public record AuditEvent(
        AuditEventType type,
        Instant timestamp,
        String correlationId,
        String actor,
        String resource,
        AuditOutcome outcome,
        String reason) {

    /** Acteur d'un événement sans compte authentifié. */
    public static final String ANONYMOUS = "anonymous";

    private static final Pattern CORRELATION = Pattern.compile("[A-Za-z0-9-]{1,64}");
    private static final Pattern ACTOR = Pattern.compile("[A-Za-z0-9._:-]{1,64}");
    private static final Pattern RESOURCE = Pattern.compile("[A-Za-z0-9._:-]{1,40}");
    private static final Pattern REASON = Pattern.compile("[a-z0-9_]{1,32}");

    public AuditEvent {
        Objects.requireNonNull(type, "type");
        Objects.requireNonNull(timestamp, "timestamp");
        Objects.requireNonNull(outcome, "outcome");
        require(CORRELATION, correlationId, "corrélation");
        require(ACTOR, actor, "acteur");
        if (resource != null) {
            require(RESOURCE, resource, "ressource");
        }
        require(REASON, reason, "motif");
    }

    /**
     * Événement daté par {@code clock}, avec l'identifiant de corrélation de la requête en cours.
     *
     * @param actor {@code sub} pseudonyme, ou null pour {@value #ANONYMOUS}
     */
    public static AuditEvent of(AuditEventType type, String actor, String resource, AuditOutcome outcome,
                                String reason, Clock clock) {
        return new AuditEvent(type, clock.instant(), Correlation.current(), actor == null ? ANONYMOUS : actor,
                resource, outcome, reason);
    }

    private static void require(Pattern pattern, String value, String field) {
        if (value == null || !pattern.matcher(value).matches()) {
            throw new IllegalArgumentException("Champ d'audit invalide : " + field);
        }
    }
}
