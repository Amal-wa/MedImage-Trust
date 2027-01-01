package tn.medimagetrust.common.audit;

import tn.medimagetrust.common.log.Correlation;

import java.time.Clock;
import java.time.Instant;
import java.util.Objects;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Événement d'audit à schéma fixe. Aucun champ ne porte une valeur reçue d'un client.
 *
 * @param tenant        tenant dont la chaîne d'audit reçoit l'événement (une chaîne par tenant) : celui du jeton
 *                      vérifié ou du compte, ou {@code TenantIds.PLATFORM} pour ce qui n'appartient à aucun
 *                      établissement ; jamais une valeur reçue du client
 * @param type          type (liste fermée)
 * @param timestamp     instant UTC
 * @param correlationId identifiant de corrélation de la requête ({@code [A-Za-z0-9-]}, 64 caractères au plus)
 * @param actor         {@code sub} pseudonyme du compte, ou {@value #ANONYMOUS}
 * @param resource      identifiant opaque de la ressource ({@code [A-Za-z0-9._:-]}, 40 caractères au plus), ou null
 * @param outcome       résultat
 * @param reason        code court fixé par le code ({@code [a-z0-9_]}, 32 caractères au plus), jamais une valeur reçue
 */
public record AuditEvent(
        UUID tenant,
        AuditEventType type,
        Instant timestamp,
        String correlationId,
        String actor,
        String resource,
        AuditOutcome outcome,
        String reason) {

    /** Acteur d'un événement sans compte authentifié. */
    public static final String ANONYMOUS = "anonymous";

    /*
     * Listes blanches. Corrélation et acteur : identiques à celles de la chaîne (api, tn.medimagetrust.audit.AuditEvent)
     * et du CHECK SQL ; ressource : même alphabet, 40 caractères pour laisser la place au préfixe TYPE: de la chaîne ;
     * motif : sous-ensemble de cet alphabet. Égalité prouvée par AuditIdentifiersSyncTest (api).
     */
    /** Identifiant de corrélation. */
    public static final String CORRELATION_REGEX = "[A-Za-z0-9-]{1,64}";
    /** Acteur : {@code sub} pseudonyme (ni espace, ni {@code @} : jamais une adresse). */
    public static final String ACTOR_REGEX = "[A-Za-z0-9._:-]{1,64}";
    /** Ressource : identifiant opaque. */
    public static final String RESOURCE_REGEX = "[A-Za-z0-9._:-]{1,40}";
    /** Motif : code court fixé par le code. */
    public static final String REASON_REGEX = "[a-z0-9_]{1,32}";

    private static final Pattern CORRELATION = Pattern.compile(CORRELATION_REGEX);
    private static final Pattern ACTOR = Pattern.compile(ACTOR_REGEX);
    private static final Pattern RESOURCE = Pattern.compile(RESOURCE_REGEX);
    private static final Pattern REASON = Pattern.compile(REASON_REGEX);

    public AuditEvent {
        Objects.requireNonNull(tenant, "tenant");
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
     * @param tenant tenant de la chaîne qui reçoit l'événement
     * @param actor  {@code sub} pseudonyme, ou null pour {@value #ANONYMOUS}
     */
    public static AuditEvent of(UUID tenant, AuditEventType type, String actor, String resource,
                                AuditOutcome outcome, String reason, Clock clock) {
        return new AuditEvent(tenant, type, clock.instant(), Correlation.current(), actor == null ? ANONYMOUS : actor,
                resource, outcome, reason);
    }

    private static void require(Pattern pattern, String value, String field) {
        if (value == null || !pattern.matcher(value).matches()) {
            throw new IllegalArgumentException("Champ d'audit invalide : " + field);
        }
    }
}
