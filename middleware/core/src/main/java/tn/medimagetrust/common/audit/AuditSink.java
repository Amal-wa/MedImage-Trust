package tn.medimagetrust.common.audit;

/**
 * Destination des événements d'audit : api écrit dans sa chaîne ({@code api.rest.AuditChainSink}), iam dans la table
 * {@code audit_log} ({@code iam.audit.data.RepositoryAuditSink}, format de {@link AuditChainFormat}). Core ne fournit <b>aucune</b>
 * implémentation.
 *
 * <p>Si aucune implémentation n'est disponible, ou si {@link #record} lève une exception, la requête qui devait être
 * auditée est refusée (journal obligatoire, échec fermé).</p>
 */
public interface AuditSink {

    /**
     * Enregistre l'événement.
     *
     * @throws RuntimeException si l'événement n'a pas pu être écrit : l'appelant refuse l'opération
     */
    void record(AuditEvent event);
}
