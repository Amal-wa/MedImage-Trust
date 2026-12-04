package tn.medimagetrust.iam.audit.data;

import jakarta.data.Limit;
import jakarta.persistence.EntityManagerFactory;
import tn.medimagetrust.common.audit.AuditChainFormat;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.data.DataSessions;

import java.util.List;
import java.util.Objects;
import java.util.function.Supplier;

/**
 * Destination d'audit d'iam : la table {@code audit_log} existante ({@code api/db/001_audit_log.sql}), par le dépôt
 * Jakarta Data {@link AuditRepository}.
 *
 * <p>Dans une transaction : verrou consultatif {@code pg_advisory_xact_lock(hashtext('medimage.audit_log'))} (le même
 * que celui du déclencheur d'insertion, ce qui sérialise les écrivains d'api et d'iam), lecture de la tête, calcul de
 * l'entrée par {@link AuditChainFormat} (mêmes octets que api et que le déclencheur), insertion. Le déclencheur
 * recalcule le hash et refuse toute entrée qui diffère.</p>
 *
 * <p>Toute erreur lève {@link IllegalStateException} : {@code Audit.record} renvoie faux et l'opération auditée est
 * refusée (journal obligatoire, échec fermé).</p>
 */
public final class RepositoryAuditSink implements AuditSink {

    private final DataSessions sessions;

    public RepositoryAuditSink(Supplier<EntityManagerFactory> factory) {
        this.sessions = new DataSessions(Objects.requireNonNull(factory, "factory"));
    }

    @Override
    public void record(AuditEvent event) {
        Objects.requireNonNull(event, "event");
        try {
            sessions.inTransaction(s -> {
                AuditRepository repo = new AuditRepository_(s);
                repo.lockChain();
                List<AuditLogEntry> head = repo.latest(Limit.of(1));
                long seq = head.isEmpty() ? 1 : head.get(0).getSeq() + 1;
                byte[] prev = head.isEmpty() ? AuditChainFormat.GENESIS : head.get(0).getEntryHash();
                AuditChainFormat.Entry e = AuditChainFormat.entryFor(seq, event);
                repo.insert(new AuditLogEntry(e.seq(), e.tsMillis(), e.type(), e.actor(), e.resource(), e.result(),
                        e.corr(), e.digest(), prev, AuditChainFormat.entryHash(prev, e)));
                return null;
            });
        } catch (RuntimeException ex) {
            throw new IllegalStateException("Écriture d'audit impossible");
        }
    }
}
