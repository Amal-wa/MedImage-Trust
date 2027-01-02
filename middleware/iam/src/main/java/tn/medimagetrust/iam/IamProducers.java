package tn.medimagetrust.iam;

import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Produces;
import jakarta.inject.Inject;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.watch.ServerErrors;

/**
 * Destination d'audit fournie aux filtres de core dans iam, la table {@code audit_log}, et compteur de ses réponses 5xx.
 *
 * <p>Liste de révocation : iam n'en déclare <b>aucune</b>. Ses filtres utilisent le bean
 * {@code RepositoryTokenRevocationList} de core, comme api (lecture de {@code revoked_token} par l'unité
 * {@code revocation}, source {@code MedImageDS}, rôle {@code revocation_reader}). iam n'écrit dans cette même table que par
 * {@link IamComponents#revocations()} (unité {@code iam}, source {@code MedImageIamDS}, rôle {@code iam_app}).</p>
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

    @Produces
    public ServerErrors serverErrors() {
        return components.serverErrors();
    }
}
