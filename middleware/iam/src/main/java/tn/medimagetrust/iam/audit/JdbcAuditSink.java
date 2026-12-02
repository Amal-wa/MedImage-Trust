package tn.medimagetrust.iam.audit;

import tn.medimagetrust.common.audit.AuditChainFormat;
import tn.medimagetrust.common.audit.AuditEvent;
import tn.medimagetrust.common.audit.AuditSink;

import javax.sql.DataSource;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Objects;
import java.util.function.Supplier;

/**
 * Destination d'audit d'iam : la table {@code audit_log} existante ({@code api/db/001_audit_log.sql}).
 *
 * <p>Dans une transaction : verrou consultatif {@code pg_advisory_xact_lock(hashtext('medimage.audit_log'))} (le même
 * que celui du trigger d'insertion, ce qui sérialise les écrivains d'api et d'iam), lecture de la tête, calcul de
 * l'entrée par {@link AuditChainFormat} (mêmes octets que api et que le trigger), insertion. Le trigger recalcule le
 * hash et refuse toute entrée qui diffère.</p>
 *
 * <p>Toute erreur lève {@link IllegalStateException} : {@code Audit.record} renvoie faux et l'opération auditée est
 * refusée (journal obligatoire, échec fermé).</p>
 */
public final class JdbcAuditSink implements AuditSink {

    private final Supplier<DataSource> dataSource;

    public JdbcAuditSink(Supplier<DataSource> dataSource) {
        this.dataSource = Objects.requireNonNull(dataSource, "dataSource");
    }

    @Override
    public void record(AuditEvent event) {
        Objects.requireNonNull(event, "event");
        try (Connection c = dataSource.get().getConnection()) {
            c.setAutoCommit(false);
            try {
                try (PreparedStatement lock = c.prepareStatement(
                        "SELECT pg_advisory_xact_lock(hashtext('medimage.audit_log'))")) {
                    lock.execute();
                }
                long seq = 1;
                byte[] prev = AuditChainFormat.GENESIS;
                try (PreparedStatement head = c.prepareStatement(
                        "SELECT seq, entry_hash FROM audit_log ORDER BY seq DESC LIMIT 1");
                     ResultSet rs = head.executeQuery()) {
                    if (rs.next()) {
                        seq = rs.getLong(1) + 1;
                        prev = rs.getBytes(2);
                    }
                }
                AuditChainFormat.Entry e = AuditChainFormat.entryFor(seq, event);
                try (PreparedStatement ins = c.prepareStatement("INSERT INTO audit_log (seq, ts_ms, type, actor, "
                        + "resource, result, corr, digest, prev_hash, entry_hash) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)")) {
                    ins.setLong(1, e.seq());
                    ins.setLong(2, e.tsMillis());
                    ins.setString(3, e.type());
                    ins.setString(4, e.actor());
                    ins.setString(5, e.resource());
                    ins.setString(6, e.result());
                    ins.setString(7, e.corr());
                    ins.setString(8, e.digest());
                    ins.setBytes(9, prev);
                    ins.setBytes(10, AuditChainFormat.entryHash(prev, e));
                    ins.executeUpdate();
                }
                c.commit();
            } catch (SQLException | RuntimeException ex) {
                c.rollback();
                throw ex;
            }
        } catch (SQLException | RuntimeException ex) {
            throw new IllegalStateException("Écriture d'audit impossible");
        }
    }
}
