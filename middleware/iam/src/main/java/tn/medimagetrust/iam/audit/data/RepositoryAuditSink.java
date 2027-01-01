package tn.medimagetrust.iam.audit.data;

import jakarta.data.Limit;
import jakarta.persistence.EntityManagerFactory;
import tn.medimagetrust.common.audit.AuditChainFormat;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditSink;
import tn.medimagetrust.common.data.DataSessions;
import tn.medimagetrust.common.watch.RefusalBudget;

import java.util.List;
import java.util.Objects;
import java.util.UUID;
import java.util.function.Supplier;

/**
 * Destination d'audit d'iam : la table {@code audit_log} existante ({@code api/db/migration/V1__audit_log.sql}), par le dépôt
 * Jakarta Data {@link AuditRepository}.
 *
 * <p><b>Une chaîne par tenant</b> ({@code api/db/migration/V2__audit_log_multi_tenant.sql}). L'événement est écrit dans la
 * chaîne de son tenant ({@link AuditEvent#tenant()}), dans une transaction ouverte dans ce tenant : verrou consultatif
 * {@code pg_advisory_xact_lock(hashtext('medimage.audit_log:<tenant>'))} (le même que celui du déclencheur
 * d'insertion, ce qui sérialise les écrivains d'api et d'iam d'un même tenant), lecture de la tête du tenant, calcul
 * de l'entrée par {@link AuditChainFormat} (mêmes octets que api et que le déclencheur ; première entrée chaînée à
 * {@link AuditChainFormat#genesis(UUID)}), insertion. Le déclencheur recalcule le hash, exige le tenant de la session
 * et refuse toute entrée qui diffère.</p>
 *
 * <p><b>Alertes.</b> Un changement de compte sensible ({@link AccountAlerts}) lève l'alerte A5 dans la même transaction : l'un
 * n'existe jamais sans l'autre, que le changement vienne de la PWA ou d'un outil du serveur. Refus répétés : nombre d'entrées
 * borné ({@link RefusalBudget}).</p>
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
            UUID tenant = event.tenant();
            sessions.inTransaction(tenant, s -> {
                AuditRepository repo = new AuditRepository_(s);
                if (RefusalBudget.covers(event) && !RefusalBudget.take(s, event, event.timestamp())) {
                    return null; // compté en base, résumé plus tard : la requête, elle, est refusée
                }
                repo.lockChain(tenant);
                List<AuditLogEntry> head = repo.latest(Limit.of(1));
                long seq = head.isEmpty() ? 1 : head.get(0).getSeq() + 1;
                byte[] prev = head.isEmpty() ? AuditChainFormat.genesis(tenant) : head.get(0).getEntryHash();
                AuditChainFormat.Entry e = AuditChainFormat.entryFor(seq, event);
                repo.insert(new AuditLogEntry(e.seq(), e.tsMillis(), e.type(), e.actor(), e.resource(), e.result(),
                        e.corr(), e.digest(), prev, AuditChainFormat.entryHash(prev, e)));
                AccountAlerts.detail(event).ifPresent(detail -> repo.raisePrivilegeAlert(detail, event.correlationId(),
                        event.timestamp()));
                return null;
            });
        } catch (RuntimeException ex) {
            throw new IllegalStateException("Écriture d'audit impossible");
        }
    }
}
