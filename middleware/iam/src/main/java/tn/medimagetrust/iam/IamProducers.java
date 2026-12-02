package tn.medimagetrust.iam;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Produces;
import jakarta.inject.Inject;
import tn.medimagetrust.common.audit.AuditSink;

/**
 * Destination d'audit fournie aux filtres de core dans iam : la table {@code audit_log}.
 *
 * <p>Liste de révocation : iam n'en déclare <b>aucune</b>. Ses filtres utilisent le bean
 * {@code JdbcTokenRevocationList} de core, comme api (lecture de {@code revoked_token} par la source
 * {@code MedImageDS}, rôle {@code revocation_reader}). iam n'écrit dans cette même table que par
 * {@link IamComponents#revocations()} (source {@code MedImageIamDS}, rôle {@code iam_app}).</p>
 */
@ApplicationScoped
public class IamProducers {

    @Inject
    IamComponents components;

    @Produces
    @ApplicationScoped
    public AuditSink auditSink() {
        return components.auditSink();
    }
}
